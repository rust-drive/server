use rocket::fs::NamedFile;
use rocket::fs::{FileServer, relative };
use rocket::{ routes, State, tokio };
use rocket::http::{Status, ContentType, HeaderMap, Header as Httpheader};
use rocket::response::Response;
use rocket::request::{self, Outcome, Request, FromRequest};
use rocket::fairing::{Fairing, Info, Kind};
use rocket::data::{Data, ToByteUnit};

use std::io::Write;

use tokio_postgres::{NoTls, Error, Config};
use tokio::fs::File;
use tokio::io::AsyncWriteExt;
use tokio::io::AsyncReadExt;


use std::time::SystemTime;
use time::{OffsetDateTime, format_description::well_known::Rfc2822, format_description::well_known::Iso8601};


use std::path::{Path, PathBuf};
use std::hash::{DefaultHasher, Hash, Hasher};
//use std::fs::File;
use std::fs;

// for processing Json post requests
use rocket::post;
use rocket::serde::json::Json;

// for parsing xml
use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::writer::Writer;
//use quick_xml::Error;
use std::io::Cursor;


// for JWT
use serde::{ Serialize, Deserialize };
use jsonwebtoken::{encode, decode, Header, Algorithm, Validation, EncodingKey, DecodingKey};

// for Basic Auth
use http_auth_basic::{Credentials, AuthBasicError};


// Set constants for development
const USERNAME: &str = "john";
const PASSWORD: &str = "doe";

const DB_DEVELOPMENT_RESET: bool = true;

const DB_HOSTNAME: &str = "database";
const DB_NAME: &str = "cloud";
const DB_USERNAME: &str = "admin";
const DB_PASSWORD: &str = "cloud-dev-123";

const TOKEN_SECRET: &str = "This-Is-A-Secret!";

const DATA_PATH: &str = "data/";

#[macro_use] extern crate rocket;

// Struct, that holds the database connection
struct MyConfig {
    // user_val: String,
    db_connect: tokio_postgres::Client,
}

// Setup database connection
async fn init_db() -> Result<tokio_postgres::Client, Error> {

    let mut reset = false;

    // Setup test Configuration
    let (test_client, test_connection) = Config::new()
        .host(DB_HOSTNAME)
        .user(DB_USERNAME)
        .port(5432)
        .password(DB_PASSWORD)
        .connect(NoTls)
        .await
        .unwrap();

    // Start test connection
    let test_runtime = tokio::spawn(async move {
        if let Err(e) = test_connection.await {
            eprintln!("Could not connect to Database: {}", e);
        }
    });

    // Query for the database
    let query = &*format!("SELECT datname FROM pg_database WHERE datname = '{}'", DB_NAME);
    let databases = test_client.query(query, &[]).await.unwrap();

    // Check if database exists
    let database_exists = databases.len() != 0;

    // Reset the database if it does not exist or in development
    reset = !database_exists | DB_DEVELOPMENT_RESET;

    // Create the database
    if reset {

        // Drop the database if it just was faulty
        let query = &*format!("DROP DATABASE {}", DB_NAME);
        match test_client.query(query, &[]).await {
            Ok(_) => (),
            Err(e) => eprintln!("Query failed: {}", e),
        }

        // Create the database
        println!("Database {} does not exist. Creating it...", DB_NAME);
        let query = format!("CREATE DATABASE {}", DB_NAME);
        let response = test_client.query(query.as_str(), &[]).await.unwrap();
    }

    // Terminate the testconnection
    test_runtime.abort();


    // Setup real connection
    let (client, connection) = Config::new()
        .host(DB_HOSTNAME)
        .user(DB_USERNAME)
        .port(5432)
        .password(DB_PASSWORD)
        .dbname(DB_NAME)
        .connect(NoTls)
        .await
        .unwrap();

    // Start real connection
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("database connection error: {}", e);
        }
    });

    // Fill the Database with default tables and data
    if reset {

        // Create users table
        let response = client.query(
            r#"
            CREATE TABLE "public"."users" (
                "username" text NOT NULL,
                "password_hash" text NOT NULL,
                CONSTRAINT "users_pkey" PRIMARY KEY ("username")
            ) WITH (oids = false);
            "#
        , &[]).await.unwrap();
        let query = &*format!("INSERT INTO users (username, password_hash) VALUES ('{}', '{}');", USERNAME, hash_password(PASSWORD));
        let response = client.query(query, &[]).await.unwrap();

    }

    Ok(client)

}

// For user interface
#[get("/<_path..>")]
async fn index(_path: PathBuf) -> Option<NamedFile> {
    NamedFile::open(relative!("app/index.html")).await.ok()
}



// Define Credentials
#[derive(Debug, Serialize, Deserialize)]
struct BasicCredentials{
    user_id: String,
    password: String,
}

#[derive(Debug)]
enum BasicError {
    InvalidScheme
}

impl BasicCredentials {
    fn from_credentials(credentials: Credentials) -> Self {
        BasicCredentials {
            user_id: credentials.user_id,
            password: credentials.password,
        }
    }
}

// Only Allow Requests with Cridentals
#[rocket::async_trait]
impl<'r> FromRequest<'r> for BasicCredentials {
    type Error = BasicError;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        // Extract Bearer Token from Authorisation Header
        match request.headers().get_one("Authorization") {
            None => Outcome::Error( (Status::Unauthorized, BasicError::InvalidScheme) ),
            Some(auth_header) => Outcome::Success( BasicCredentials::from_credentials( Credentials::from_header(auth_header.to_string()).unwrap() ) ),
        }
    }
}


// Define JWT Claims
#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    exp: usize,
    username: String,
    comment: String,
}

// The JWT can be missing or Invalid
#[derive(Debug)]
enum ClaimsError {
    Missing,
    Invalid,
}

// Claims constructors and functions
impl Claims {

    // Build a JWT from the claims
    fn encode(&self) -> Result<String, jsonwebtoken::errors::Error> {
        encode(
            &Header::default(),
            &self,
            &EncodingKey::from_secret( TOKEN_SECRET.as_ref() ),
        )
    }

    // Extract claims from JWT
    fn decode(token: String) -> Result<Self, jsonwebtoken::errors::Error> {
        let decoded = decode::<Claims>(
            &token,
            &DecodingKey::from_secret( TOKEN_SECRET.as_ref() ),
            &Validation::default()
        );

        match decoded {
            Ok(result) => Ok(result.claims),
            Err(e) => Err(e),
        }
    }
}

// Get Claims from Authorisation header, and only let correct ones pass
#[rocket::async_trait]
impl<'r> FromRequest<'r> for Claims {
    type Error = ClaimsError;
    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        
        // Extract Bearer Token from Authorisation Header
        match request.headers().get_one("Authorization") {
            None => Outcome::Error( (Status::Unauthorized, ClaimsError::Missing) ),
            Some(token) if token.starts_with("Bearer ") => {
                println!("got a bearer token: {}", token.strip_prefix("Bearer ").expect("deafuq?"));
                match Claims::decode(token.strip_prefix("Bearer ").expect("deafuq?").to_string()) {
                    Ok(claims) => Outcome::Success( claims ),
                    Err(e) => {
                        println!("{:?}", e);
                        Outcome::Error( (Status::Unauthorized, ClaimsError::Invalid) )
                    }
                }
            },
            Some(_) => Outcome::Error( (Status::Unauthorized, ClaimsError::Invalid) ),
        }
    }
}

// Implement a simple authentication system
#[get("/get-token")]
async fn get_token(state: &State<MyConfig>, credentials: BasicCredentials) -> (Status, String) {
    let claims = Claims {
        exp: 1764089476,
        username: credentials.user_id.clone(),
        comment: "This is my Token!".to_string(),
    };

    let password_hash = &*hash_password(&credentials.password);
    let query = &*format!("SELECT * FROM users WHERE username = '{}'", credentials.user_id);
    let response = state.db_connect.query_one(query, &[]).await;
    //let db_password_hash: String = response[0].get("password_hash");

    match response {
        Ok(row) => {
            let db_password_hash: String = row.get("password_hash");
            if password_hash == db_password_hash {
                ( Status::Ok, claims.encode().unwrap() )
            } else {
                ( Status::Unauthorized, format!("Wrong password for {}", credentials.user_id) )
            }
        },
        Err(_) => ( Status::Unauthorized, format!("User {} does not exist!", credentials.user_id) ),
    }
}

// Route to test if the Token works
#[get("/test-token")]
async fn test_token(claims: Claims) -> String {
    format!("Success!! {}", claims.username)
}

// Hash command for Password
fn hash_password(password: &str) -> String {
    let mut hasher = DefaultHasher::new();
    password.hash(&mut hasher);
    hasher.finish().to_string()
}

/*
// For API
#[get("/<command>/<path..>")]
async fn api(state: &State<MyConfig>, command: &str, path: PathBuf) -> String {

    // match the command to its designated function
    match command {
        //"auth" => auth(state, path).await,
        "list-files"
        _ => format!("unknown command"),
    }
}
*/

// Lists all Files in the directory along with their sizes
#[get("/file-list/<path..>")]
async fn file_list(claims: Claims, path: PathBuf) -> Result<Json<Vec<FileListItem>>, Status> {
    // Get the path to the user's directory
    let path = PathBuf::from(DATA_PATH).join(&claims.username).join(path);

    // Read the directory
    let paths = match fs::read_dir(path) {
        Ok(paths) => paths,
        Err(_) => return Err(Status::NotFound), // Return 404 if the user's directory does not exist
    };

    // Create a list of the files in the directory along with their sizes
    let mut file_list = Vec::new();
    for entry in paths {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue, // Skip any paths that have errors
        };
        let file_name = entry.file_name().to_string_lossy().to_string();
        let is_folder = entry.file_type().unwrap().is_dir();
        let file_size = match entry.metadata() {
            Ok(metadata) => metadata.len(),
            Err(_) => continue, // Skip if unable to get metadata
        };
        // Add the file name, folder status and size to the list
        file_list.push(FileListItem {
            name: file_name,
            folder: is_folder,
            size: file_size,
        });
    }

    // Return the list of files with sizes
    Ok(Json(file_list))
}

#[derive(Serialize)]
struct FileListItem {
    name: String,
    folder: bool,
    size: u64,
}

// Rename a file
#[get("/file-rename?<input>&<output>")]
async fn file_rename(claims: Claims, input: String, output: String) -> Result<String, Status> {
    // Convert input and output to PathBuf
    let input_path = PathBuf::from(DATA_PATH).join(&claims.username).join(input);
    let output_path = PathBuf::from(DATA_PATH).join(&claims.username).join(output);

    // Rename the file
    match fs::rename(input_path, output_path) {
        Ok(_) => Ok("Success".to_string()),
        Err(_) => Err(Status::NotFound), // Return 404 if the file does not exist
    }
}

// Copy a file
#[get("/file-copy?<input>&<output>")]
async fn file_copy(claims: Claims, input: String, output: String) -> Result<String, Status> {
    // Convert input and output to PathBuf
    let input_path = PathBuf::from(DATA_PATH).join(&claims.username).join(input);
    let output_path = PathBuf::from(DATA_PATH).join(&claims.username).join(output);

    // Copy the file
    match fs::copy(input_path, output_path) {
        Ok(_) => Ok("Success".to_string()),
        Err(_) => Err(Status::NotFound), // Return 404 if the file does not exist
    }
}

// Get the content of a file
#[get("/file-content/<path..>")]
async fn file_content(claims: Claims, path: PathBuf) -> Result<NamedFile, Status> {
    // Get the path to the user's file
    let path = PathBuf::from(DATA_PATH).join(&claims.username).join(path);

    // Open the file
    let file = match NamedFile::open(path).await {
        Ok(file) => file,
        Err(_) => return Err(Status::NotFound), // Return 404 if the file does not exist
    };

    // Return the file
    Ok(file)
}

#[options("/<_..>")]
fn all_options() {
    /* Intentionally left empty */
}

pub struct CORS;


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
        response.set_header(Httpheader::new("Access-Control-Allow-Methods", "POST, GET, PATCH, OPTIONS, MKCOL, PUT, PROPFIND, MOVE, DELETE, COPY"));
        response.set_header(Httpheader::new("Access-Control-Allow-Headers", "Authorization, Content-Type"));
        response.set_header(Httpheader::new("Access-Control-Allow-Credentials", "true"));
        response.set_header(Httpheader::new("Allow", "POST, GET, PATCH, OPTIONS, MKCOL, PUT, PROPFIND, MOVE, DELETE, COPY"));
        response.set_header(Httpheader::new("DAV", "1,2"));
        response.set_header(Httpheader::new("WWW-Authenticate", "Basic realm=\"Dev\", charset=\"UTF-8\""));
        
    }
}

// Implements Basic authenticaion
async fn basic_auth(request: &Request<'_>) -> Option<User> {
    // Read Auth header
    match request.headers().get_one("Authorization") {
        None => None,
        Some(auth_header) => {

            // Parse Auth header
            match Credentials::from_header(auth_header.to_string()) {
                Ok(credentials) => {

                    // Load the Database Connection
                    let state = request.rocket().state::<MyConfig>().unwrap();
                    let password_hash = &*hash_password(&credentials.password);
                    let query = &*format!("SELECT * FROM users WHERE username = '{}'", credentials.user_id);
                    let response = state.db_connect.query_one(query, &[]).await;

                    // Check if user exists
                    match response {

                        // User exists
                        Ok(row) => {
                            // Check if password is valid
                            let db_password_hash: String = row.get("password_hash");
                            if password_hash == db_password_hash {
                                // Password is valid
                                //Outcome::Success( BasicAuth { username: credentials.user_id } )
                                Some( User { username: credentials.user_id, groups: Vec::from(["workgroup".to_string()]) } )
                            } else {
                                // Password is incorrect
                                None
                            }
                        },

                        // User does not Exist
                        Err(_) => None,
                    }
                },
                Err(_) => None,
            }
        }
    }
}

// Implements Bearer authentication
async fn bearer_auth(request: &Request<'_>) -> Option<User> {
    // Read Auth header
    match request.headers().get_one("Authorization") {
        Some(auth_header) => {
            // Check if Auth method is Bearer
            match auth_header.starts_with("Bearer ") {
                true => {
                    // Decode and check validity
                    match Claims::decode(auth_header.strip_prefix("Bearer ").expect("Impossible Error").to_string()) {
                        Ok(claims) => Some( User { username: claims.username, groups: Vec::from(["workgroup".to_string()]) } ),
                        Err(_) => None,
                    }
                },
                false => None,
            }
        },
        None => None,
    }
}

// Implements Cookie authentication
async fn cookie_auth(request: &Request<'_>) -> Option<User> {
    match request.cookies().get("rd_token").map(|c| c.value()) {
        Some(token) => {
            match Claims::decode(token.to_string()) {
                Ok(claims) => Some( User { username: claims.username, groups: Vec::from(["workgroup".to_string()]) } ),
                Err(_) => None,
            }
        },
        None => None,
    }
}

// Define Auth
struct Auth {
    user: User,
    auth_type: AuthMethod,
}

// Define all user information
struct User {
    username: String,
    groups: Vec<String>,
}

// Define Authentication methods
enum AuthMethod {
    Basic,
    Bearer,
    Cookie,
}

// Authenticate
#[rocket::async_trait]
impl<'r> FromRequest<'r> for Auth {
    type Error = ();
    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {

        println!("{:?}", request);

        // Try Cookie authentication
        if let Some(user) = cookie_auth(request).await {
            return Outcome::Success( Auth { user: user, auth_type: AuthMethod::Cookie } );
        }

        // Try Bearer authentication
        if let Some(user) = bearer_auth(request).await {
            return Outcome::Success( Auth { user: user, auth_type: AuthMethod::Bearer } );
        }

        // Try Basic authentication
        if let Some(user) = basic_auth(request).await {
            return Outcome::Success( Auth { user: user, auth_type: AuthMethod::Basic } );
        }

        Outcome::Error( (Status::Unauthorized, ()) )
    }
}


#[get("/<path..>")]
async fn get_file(path: PathBuf, auth: Auth) -> Option<NamedFile> {
    if has_permission(&path, &auth) {

        // Get the path to the user's file
        let path = PathBuf::from(DATA_PATH).join(path);

        // Open the file
        return NamedFile::open(path).await.ok()
    }

    return None
}

#[route("/<path..>", method = MKCOL)]
async fn create_folder(path: PathBuf, auth: Auth) -> Status {
    if has_permission(&path, &auth) {

        // Get the path to the user's file
        let path = PathBuf::from(DATA_PATH).join(path);

        // Creates the directory
        fs::create_dir_all(path);

        // Report sucessful creation
        Status::Created
    } else {
        Status::Forbidden
    }
}

// Creates a file
#[put("/<path..>", data = "<data>")]
async fn create_file(path: PathBuf, auth: Auth, data: Data<'_>) -> Status {
    // Check for path permission
    if !has_permission(&path, &auth) {
        return Status::Forbidden;
    }

    let full_path = PathBuf::from(DATA_PATH).join(path);

    // Create missing directories
    if let Some(parent) = full_path.parent() {
        if let Err(e) = tokio::fs::create_dir_all(parent).await {
            eprintln!("Failed to create directories: {}", e);
            return Status::InternalServerError;
        }
    }

    // Open file async
    let mut file = match File::create(&full_path).await {
        Ok(file) => file,
        Err(e) => {
            eprintln!("Failed to create file: {}", e);
            return Status::InternalServerError;
        }
    };

    // Set maximal limit
    let mut stream = data.open(10.gibibytes());

    // Set Buffer size
    let mut buf = vec![0u8; 262_144];

    loop {
        // Read file in Chunks
        let bytes_read = match stream.read(&mut buf).await {
            // End the Stream
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                eprintln!("Failed to read data: {}", e);
                return Status::InternalServerError;
            }
        };

        // Write Chunk into file
        if let Err(e) = file.write_all(&buf[..bytes_read]).await {
            eprintln!("Failed to write to file: {}", e);
            return Status::InternalServerError;
        }
    }

    // Datei synchronisieren (optional, aber empfohlen)
    if let Err(e) = file.sync_all().await {
        eprintln!("Failed to sync file: {}", e);
        return Status::InternalServerError;
    }

    Status::Created
}

#[route("/dav/<path..>", method = PROPFIND, rank = 1)]
async fn route_propfind(path: PathBuf, auth: Auth) -> ( Status, String ){

    // Call the propfind Handler
    let response = propfind(path, auth);

    ( Status::MultiStatus, response )
}

#[route("/dav", method = PROPFIND, rank = 1)]
async fn route_propfind_root(auth: Auth) -> ( Status, String ){

    // Set empty root path
    let path = PathBuf::from("");

    // Call the propfind Handler
    let response = propfind(path, auth);

    ( Status::MultiStatus, response )
}

fn system_time_to_rfc2822(st: SystemTime) -> String {
    let datetime = OffsetDateTime::from(st);
    datetime.format(&Rfc2822).unwrap()
}

fn system_time_to_iso8601(st: SystemTime) -> String {
    let datetime = OffsetDateTime::from(st);
    datetime.format(&Iso8601::DEFAULT).unwrap()
}

struct Properties {
    href: String,
    lastmodified: Option<String>,
    created: Option<String>,
    is_dir: bool,
    quota_used_bytes: Option<u64>,
}

// Check if user has permission to this webdav path
    fn has_permission(path: &PathBuf, auth: &Auth) -> bool {

        // Fetch the first directory of the path
        match path.components().next() {
            Some(first_component) => {
                let first_dir = first_component.as_os_str().to_string_lossy().to_string();

                // Check if the path is the users directory
                if &auth.user.username == &first_dir {
                    return true
                }

                // Check if the path is one of the users goups
                for group in &auth.user.groups {
                    if group == &first_dir {
                        return true
                    }
                }

                // Path permission was not found
                return false
            },
            None => return false,
        }
    }


// Every Request is a allprops request
fn propfind(path: PathBuf, auth: Auth) -> String {

    // Print requested Path
    println!("Path: {:?}", path);

    let mut resources: Vec<Properties> = Vec::new();

    // When the Root folder is requested, list all groups the user has access to
    if Path::new("") == path.as_path() {
        // Debug info
        println!("Root Path!!");

        // Add the root and user directory
        resources.push(Properties{href: "/dav/".to_string(), is_dir: true, lastmodified: None, created: None, quota_used_bytes: None});
        resources.push(Properties{href: format!("/dav/{}", auth.user.username), is_dir: true, lastmodified: None, created: None, quota_used_bytes: None});

        // Iterate all groups the user belongs to
        for group in &auth.user.groups {
            resources.push(Properties{href: format!("/dav/{}", group), is_dir: true, lastmodified: None, created: None, quota_used_bytes: None});
        }
    } else {

        // Check if user is Permitted to this path
        if has_permission(&path, &auth) {
            // Assemble the full system path
            let full_path = PathBuf::from(DATA_PATH).join(&path);

            println!("Is Dir: {}", full_path.is_dir());

            // If The Path is a Directory, iterate all files in it
            if full_path.is_dir() {
                // Read all files inside the directory
                let paths = fs::read_dir(full_path).expect("Directory does not exist!");

                // Add the requested folder
                resources.push(Properties{href: format!("/dav/{}", &path.to_str().unwrap_or("")), is_dir: true, lastmodified: None, created: None, quota_used_bytes: None});

                // Iterate all paths
                for entry in paths {
                    let entry = entry.expect("Entry has an error!");
                    let file_name = entry.file_name().to_string_lossy().to_string();
                    let is_folder = entry.file_type().unwrap().is_dir();
                    
                    let metadata = entry.metadata().expect("Could not fetch Metadata!");
                    let lastmodified = metadata.modified().expect("Could not fetch lastmodified");
                    let created = metadata.created().expect("Could not fetch creation date!");
                    let size = metadata.len();

                    let properties = Properties {
                        href: format!("/dav/{}{}", &path.to_str().unwrap_or(""), file_name),
                        is_dir: is_folder,
                        lastmodified: Some(system_time_to_rfc2822(lastmodified)),
                        created: Some(system_time_to_iso8601(created)),
                        quota_used_bytes: Some(size),
                    };

                    resources.push(properties);
                }
            } else {
                if full_path.exists() {
                    // If the path is not a directory, only one entry is needed.
                    let properties = Properties {
                        href: format!("/dav/{}", &path.to_str().unwrap_or("")),
                        is_dir: false,
                        lastmodified: None,
                        created: None,
                        quota_used_bytes: None,
                    };

                    resources.push(properties);
                }
            }
        }
    }

    // Creating the response element, and inserting multistatus
    let mut response: String = "<d:multistatus xmlns:d=\"DAV:\" >".to_owned();

    // Parse all entrys to a xml
    for resource in resources {

        let href = resource.href;

        response.push_str("<d:response>");
        response.push_str(&*format!("<d:href>{href}</d:href>"));
        response.push_str("<d:propstat>");

        response.push_str("<d:prop>");

        if resource.lastmodified.is_some() {
            response.push_str(&*format!("<d:getlastmodified>{}</d:getlastmodified>", resource.lastmodified.unwrap()));
        }

        if resource.created.is_some() {
            response.push_str(&*format!("<d:creationdate>{}</d:creationdate>", resource.created.unwrap()));
        }
        

        response.push_str("<d:resourcetype>");
        if resource.is_dir {
            response.push_str("<d:collection/>");
        }
        response.push_str("</d:resourcetype>");

        if resource.quota_used_bytes.is_some() {
            response.push_str(&*format!("<d:getcontentlength>{}</d:getcontentlength>", resource.quota_used_bytes.unwrap()));
        }

        response.push_str(&*format!("<d:getetag>\"65be3862d81f3\"</d:getetag>"));

        response.push_str("</d:prop>");
        
        response.push_str("<d:status>HTTP/1.1 200 OK</d:status>");
        response.push_str("</d:propstat>");
        response.push_str("</d:response>");
    }
    response.push_str("</d:multistatus>");

    return response
}

#[delete("/dav/<path..>")]
async fn delete_resource(path: PathBuf, auth: Auth) -> Status {
    // Check if user has permission to delete this resource
    if !has_permission(&path, &auth) {
        return Status::Forbidden;
    }

    // Construct full filesystem path
    let full_path = PathBuf::from(DATA_PATH).join(path);

    // First check if the resource exists
    match fs::metadata(&full_path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                // Handle directory deletion
                match fs::remove_dir_all(&full_path) {
                    Ok(_) => Status::NoContent,  // 204 No Content for successful deletion
                    Err(e) => {
                        eprintln!("Failed to delete directory: {}", e);
                        Status::InternalServerError
                    }
                }
            } else {
                // Handle file deletion
                match fs::remove_file(&full_path) {
                    Ok(_) => Status::NoContent,
                    Err(e) => {
                        eprintln!("Failed to delete file: {}", e);
                        Status::InternalServerError
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Status::NotFound  // 404 if resource doesn't exist
        }
        Err(e) => {
            eprintln!("Failed to check resource metadata: {}", e);
            Status::InternalServerError
        }
    }
}

#[derive(Debug)]
struct DavRequest {
    destination: PathBuf,
    overwrite: bool,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for DavRequest {
    type Error = ();  // Simplified error type
    
    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        // Parse Destination header
        let destination = match request.headers().get_one("Destination") {
            Some(dest_header) => {
                match dest_header
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .splitn(2, '/')
                    .nth(1)
                {
                    Some(path) => PathBuf::from(path),
                    None => return Outcome::Error((Status::BadRequest, ())),
                }
            },
            None => return Outcome::Error((Status::BadRequest, ())),
        };

        // Parse Overwrite header (defaults to false if not present)
        let overwrite = request.headers()
            .get_one("Overwrite")
            .map(|v| v == "T")
            .unwrap_or(false);

        Outcome::Success(DavRequest { destination, overwrite })
    }
}

#[route("/<path..>", method = "MOVE")]
async fn move_resource(
    path: PathBuf,
    auth: Auth,
    dav_request: DavRequest,
) -> Status {
    // Check permissions for source path
    if !has_permission(&path, &auth) {
        return Status::Forbidden;
    }

    // Check permissions for destination path
    if !has_permission(&dav_request.destination, &auth) {
        return Status::Forbidden;
    }

    let full_src = PathBuf::from(DATA_PATH).join(path);
    let full_dest = PathBuf::from(DATA_PATH).join(&dav_request.destination);

    if full_dest.exists() && !dav_request.overwrite {
        return Status::PreconditionFailed;
    }

    // Perform the move
    match fs::rename(&full_src, &full_dest) {
        Ok(_) => Status::NoContent,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Status::NotFound,
        Err(e) => {
            eprintln!("Move failed: {}", e);
            Status::InternalServerError
        }
    }
}

#[launch]
async fn rocket() -> _ {
    rocket::build()
        //.mount("/rsc", FileServer::from(relative!("app"))) // Resources for SPA
        //.mount("/app", routes![index]) // SPA itself
        //.mount("/api", routes![api]) // API
        .attach(CORS)
        .mount("/", routes![all_options, route_propfind, route_propfind_root, delete_resource])
        .mount("/api", routes![file_list, file_content, file_rename, file_copy]) // API
        .mount("/auth", routes![get_token, test_token]) // auth
        .mount("/dav", routes![get_file, create_folder, create_file, ])
        //.mount("/auth", routes![test_token]) // auth
        .manage(MyConfig{db_connect: init_db().await.unwrap()}) // Database Connection
}
