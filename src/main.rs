
// Import Rocket Macros
use rocket::get;
use rocket::launch;
use rocket::routes;

use rocket::Response;
use rocket::http::Header as Httpheader;
use rocket::http::{CookieJar, Cookie, SameSite, Status};
use rocket::State;

use rocket::request::{self, Outcome, Request, FromRequest};

use rocket::fairing::{Info, Fairing, Kind};

// import macros for json handling
use serde::{Serialize, Deserialize};

// import file operations
use std::fs;
use std::path::Path;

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
    files_dir: String,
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
}

// Authentication Error types
#[derive(Debug)]
enum AuthError {
    // No authentication provided
    Missing,
    // Authentication failed
    Invalid,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for User {
    type Error = AuthError;

    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, Self::Error> {
        
        // Get Config
        let config = request.guard::<&State<Configuration>>().await.unwrap();

        // Check for authentication cookie
        let token = request.cookies().get("rustdrive_token").map(|c| c.value());
        match token {
            Some(token) => {

                // Try to decode token
                let claims = decode::<Claims>(
                    &token,
                    &DecodingKey::from_secret(config.jwt_secret.as_bytes()), 
                    &Validation::default()
                ).unwrap().claims;

                // Check if token is still valid
                if claims.users_hash != users_hash(&config).await {
                    println!("Cookie token: invalid users_hash");
                    // Check if Basic Auth is valid
                    for user in users(&config).await {
                        if user.username == claims.user.username {

                            let claims = Claims {user: user.clone(), users_hash: users_hash(&config).await};
                            let token = encode(
                                &Header::default(),
                                &claims,
                                &EncodingKey::from_secret(config.jwt_secret.as_bytes())
                            ).unwrap();

                            let cookie = Cookie::build(("rustdrive_token", token))
                                .path("/")
                                .secure(true)
                                .same_site(SameSite::Lax);
                            request.cookies().add(cookie);

                            return Outcome::Success(user);
                        }
                    }
                } else {
                    return Outcome::Success(claims.user);
                }

                println!("Cookie token: {:#?}", token);
            },
            None => println!("Cookie token: not found"),
        }

        // Check for athentication Header
        match request.headers().get_one("Authorization") {
            None => println!("Header: no auth header"),
            Some(header) if header.starts_with("Basic ")  => {
                // Try to parse Basic Auth
                let basic_creds = Credentials::from_header(header.to_string()).unwrap();

                // Check if Basic Auth is valid
                for user in users(&config).await {
                    if user.username == basic_creds.user_id {
                        if user.password_hash == digest(&basic_creds.password) {

                            let claims = Claims {user: user.clone(), users_hash: users_hash(&config).await};
                            let token = encode(
                                &Header::default(),
                                &claims,
                                &EncodingKey::from_secret(config.jwt_secret.as_bytes())
                            ).unwrap();

                            let cookie = Cookie::build(("rustdrive_token", token))
                                .path("/")
                                .secure(true)
                                .same_site(SameSite::Lax);
                            request.cookies().add(cookie);

                            return Outcome::Success(user);
                        }
                    }
                }
                println!("Header: invalid auth header");
            },
            Some(_) => println!("Header: invalid or unsupported auth header"),
        }

        // No authentication provided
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


#[launch]
async fn rocket() -> _ {
    
    // Load the Configuration file
    let json_data = fs::read_to_string(CONFIG_FILE).unwrap();
    let config: Configuration = serde_json::from_str(&json_data).unwrap();

    rocket::build()
        .attach(CORS)
        .mount("/", routes![auth_test])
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