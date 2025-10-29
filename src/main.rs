
// Import Rocket Macros
use rocket::{ get, put, delete };
use rocket::launch;
use rocket::routes;

use rocket::Response;
use rocket::http::Header as Httpheader;
use rocket::http::{CookieJar, Cookie, SameSite, Status};
use rocket::State;
use rocket::Data;

use rocket::serde::json::Json;

use rocket::data::ToByteUnit;

use rocket::tokio::fs::File;

use rocket::request::{self, Outcome, Request, FromRequest};

use rocket::fairing::{Info, Fairing, Kind};
use rocket::fs::NamedFile;

// import macros for json handling
use serde::{Serialize, Deserialize};

// import file operations
use std::fs;
use std::path::Path;
use std::time::{SystemTime, Duration};
use std::path::PathBuf;

// import hashing
use sha256::{try_digest, digest};

// for Basic Auth
use http_auth_basic::{Credentials, AuthBasicError};

// for JWT
use jsonwebtoken::{encode, decode, Header, Algorithm, Validation, EncodingKey, DecodingKey};

// path of Config file
const CONFIG_FILE: &str = "config.json";

// Config file structure
#[derive(Serialize, Deserialize, Debug)]
struct Configuration {
    users_file: String,
    jwt_secret: String,
    home_dir: String,
    apps_dir: String,
    share_dir: String,
    root_app: String,
}

// Structure of user
#[derive(Serialize, Deserialize, Debug, Clone)]
struct User {
    username: String,
    password_hash: String,
    home_directory: String,
}

// JWT Claims
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Claims {
    user: User,
    users_hash: String,
    exp: usize,
}

// Authentication Error types
#[derive(Debug)]
enum AuthError {
    // Server error
    ServerError,
    // No authentication provided
    Missing,
    // Authentication failed
    Invalid,
}
async fn generate_token(user: &User, config: &State<Configuration>) -> Result<String, jsonwebtoken::errors::Error> {
    let claims = Claims {
        user: user.clone(),
        users_hash: users_hash(&config).await,
        exp: match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
            Ok(duration) => duration.as_secs() as usize + 3600 * 24 * 365,
            Err(_) => 1893456000, // 2030-01-01 00:00:00
        },
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
    )
}

/// This trait is used to implement the `FromRequest` trait for `User`.
/// 
/// When a request is made to the server, this trait is used to extract the user
/// from the request. If the user is authenticated, the user is returned. If the
/// user is not authenticated, an error is returned.
#[rocket::async_trait]
impl<'r> FromRequest<'r> for User {
    type Error = AuthError;

    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, Self::Error> {
        // Try to get the server configuration
        let config = match request.guard::<&State<Configuration>>().await {
            Outcome::Success(config) => config,
            Outcome::Error(_) | Outcome::Forward(_) => {
                // If we can't get the config, we can't authenticate
                println!("Failed to retrieve server configuration");
                return Outcome::Error((Status::InternalServerError, AuthError::ServerError));
            }
        };

        // Check if the user is authenticated with a cookie
        let token = request.cookies().get("rustdrive_token").map(|c| c.value());
        match token {
            Some(token) => {
                // Try to decode the token
                match decode::<Claims>(
                    &token,
                    &DecodingKey::from_secret(config.jwt_secret.as_bytes()),
                    &Validation::default(),
                ) {
                    Ok(token) => {
                        let claims = token.claims;

                        // Check if the token is still valid
                        if claims.users_hash != users_hash(&config).await {
                            // If the token is not valid, check if the user
                            // is authenticated with Basic Auth
                            println!("Cookie token: invalid users_hash");
                            for user in users(&config).await {
                                if user.username == claims.user.username {
                                    match generate_token(&user, &config).await {
                                        Ok(token) => {
                                            let cookie = Cookie::build(("rustdrive_token", token))
                                                .path("/")
                                                .secure(true)
                                                .same_site(SameSite::Lax);
                                            request.cookies().add(cookie);
                                        }
                                        Err(e) => println!("Cookie token: could not encode: {}", e),
                                    }

                                    return Outcome::Success(user);
                                }
                            }
                        } else {
                            // If the token is valid, return the user
                            return Outcome::Success(claims.user);
                        }
                    }
                    Err(_) => {
                        println!("Cookie token: could not decode");
                    }
                }
            }
            None => println!("Cookie token: not found"),
        }

        // Check if the user is authenticated with Basic Auth
        match request.headers().get_one("Authorization") {
            None => println!("Header: no auth header"),
            Some(header) if header.starts_with("Basic ") => {
                // Try to parse Basic Auth
                match Credentials::from_header(header.to_string()) {
                    Ok(basic_creds) => {
                        // Check if Basic Auth is valid
                        for user in users(&config).await {
                            if user.username == basic_creds.user_id {
                                if user.password_hash == digest(&basic_creds.password) {
                                    match generate_token(&user, &config).await {
                                        Ok(token) => {
                                            let cookie = Cookie::build(("rustdrive_token", token))
                                                .path("/")
                                                .secure(true)
                                                .same_site(SameSite::Lax);
                                            request.cookies().add(cookie);
                                        }
                                        Err(e) => println!("Cookie token: could not encode: {}", e),
                                    }

                                    return Outcome::Success(user);
                                }
                            }
                        }
                        println!("Header: invalid auth header");
                    }
                    Err(e) => {
                        println!("Header: invalid auth header: {}", e);
                        return Outcome::Error((Status::Unauthorized, AuthError::Invalid));
                    }
                }
            }
            Some(_) => println!("Header: invalid or unsupported auth header"),
        }

        // If we reach this point, the user is not authenticated
        Outcome::Error((Status::Unauthorized, AuthError::Missing))
    }
}

// Generate a hash of the users file
async fn users_hash(config: &State<Configuration>) -> String {
    // Read the users file
    let input = Path::new(&config.users_file);
    // Hash the users file
    let hash = try_digest(input).unwrap();

    hash
}

// Test the Authentication
#[get("/auth-test")]
async fn auth_test(user: User) -> String {
    
    format!("{:#?}", user.username)
}

async fn users(config: &State<Configuration>) -> Vec<User> {
    let json_data = fs::read_to_string(&config.users_file).expect("Failed to read users file");
    let users: Vec<User> = serde_json::from_str(&json_data).expect("Failed to parse users file");

    users
}
use rocket::response::Responder;
#[derive(Responder)]
struct FileResponse {
    content: NamedFile,
    header: Httpheader<'static>,
}

impl FileResponse {
    pub fn new(content: NamedFile, header: Option<Httpheader<'static>>) -> Self {
        Self {
            content,
            header: header.unwrap_or_else(||
                Httpheader::new("Content-Disposition", "inline")
            ),
        }
    }
}

/// Returns a file from the server. If the `download` parameter is set to true,
/// the file will be sent with the `Content-Disposition` header set to `attachment`
/// and the file will be downloaded instead of being displayed inline.
///
/// # Errors
///
/// Returns a `Status::NotFound` if the file does not exist.
/// Returns a `Status::InternalServerError` if an error occurs while opening the file.
#[get("/<path..>?<download>")]
async fn get_file(path: PathBuf, download: Option<bool>, config: &State<Configuration>, user: User) -> Result<FileResponse, Status> {
    let file = Path::new(&config.home_dir).join(path);
    if file.exists() {
        match NamedFile::open(file).await {
            Ok(mut file) => {
                // detect "download" parameter
                match download {
                    Some(true) => {
                        // tell the browser to download the file
                        Ok(FileResponse::new(file, Some(Httpheader::new("Content-Disposition", "attachment"))))
                    }
                    _ => {
                        // just send the file
                        Ok(FileResponse::new(file, None))
                    }
                }
            }
            Err(e) => {
                println!("Error opening file: {}", e);
                // Return an Internal Server Error if an error occurs while opening the file
                Err(Status::InternalServerError)
            }
        }
    } else {
        // Return a NotFound error if the file does not exist
        Err(Status::NotFound)
    }
}

#[put("/<path..>", data = "<data>")]
async fn put_file(path: PathBuf, mut data: Data<'_>, config: &State<Configuration>, user: User) -> Result<Status, Status> {
    let path = Path::new(&config.home_dir).join(path);

    // Create file asynchronously, return InternalServerError if fails
    let mut file = File::create(path).await.map_err(|_| Status::InternalServerError)?;

    data.open(40.gibibytes())
        .stream_to(&mut file)
        .await
        .map_err(|_| Status::InternalServerError)?;

    Ok(Status::NoContent)
}

#[delete("/<path..>")]
async fn delete_file(path: PathBuf, config: &State<Configuration>, user: User) -> Result<Status, Status> {
    let path = Path::new(&config.home_dir).join(path);
    if path.exists() {
        if path.is_dir() {
            fs::remove_dir_all(path).map_err(|_| Status::InternalServerError)?;
        } else {
            fs::remove_file(path).map_err(|_| Status::InternalServerError)?;
        }
    }
    Ok(Status::NoContent)
}

#[derive(Serialize)]
struct DriveFile {
    filename: String,
    is_dir: bool,
    size: u64,
    modified: SystemTime,
}


#[get("/file-list/<path..>")]
async fn file_list(path: PathBuf, config: &State<Configuration>, user: User) -> Result<Json<Vec<DriveFile>>, Status> {
    // Join the path with the files directory
    let path = Path::new(&config.home_dir).join(path);

    // Read the directory
    let paths = fs::read_dir(path).map_err(|_| Status::InternalServerError)?;

    // Filter out any errors and collect the paths into a vector
    let files = paths
        .filter_map(|p| {
            let p = p.ok()?;
            let metadata = p.metadata().ok()?;
            Some(DriveFile {
                // Get the filename as a string
                filename: p.file_name().to_string_lossy().to_string(),
                // Check if the path is a directory
                is_dir: metadata.is_dir(),
                // Get the size of the file
                size: metadata.len(),
                // Get the last modified time of the file
                modified: metadata.modified().unwrap(),
            })
        })
        .collect::<Vec<_>>();

    // Return the list of files as JSON
    Ok(Json(files))
}



use rocket::config::{Config};
use rocket::data::Limits;

use rocket::fs::FileServer;

#[launch]
async fn rocket() -> _ {
    
    let limits = Limits::new()
        .limit("data", 40.gibibytes()); // 40 GiB

    let rocket_config = Config::figment().merge(("limits", limits));


    // Load the Configuration file
    let json_data = fs::read_to_string(CONFIG_FILE).unwrap();
    let config: Configuration = serde_json::from_str(&json_data).unwrap();

    rocket::custom(rocket_config)
        .attach(CORS)
        .mount("/auth", routes![auth_test])
        .mount("/files", routes![get_file, put_file, delete_file, file_list])
        .mount("/apps", FileServer::from(&config.apps_dir))
        .mount("/r/", FileServer::from(&(config.apps_dir.to_string() + "/" + &config.root_app.to_string())))
        .manage(config) // Save the Configuration file-contents to State
}

// Create a struct for saving the CORS Headers
pub struct CORS;

// Defining CORS Headers
#[rocket::async_trait]
impl Fairing for CORS {
    fn info(&self) -> Info {
        Info {
            name: "Add CORS headers to responses",
            kind: Kind::Response
        }
    }

    async fn on_response<'r>(&self, _request: &'r Request<'_>, response: &mut Response<'r>) {
        response.set_header(Httpheader::new("Access-Control-Allow-Origin", "*"));
        response.set_header(Httpheader::new("Access-Control-Allow-Methods", "POST, GET, PATCH, OPTIONS"));
        response.set_header(Httpheader::new("Access-Control-Allow-Headers", "Authorization, Content-Type"));
        response.set_header(Httpheader::new("Access-Control-Allow-Credentials", "true"));
    }
}