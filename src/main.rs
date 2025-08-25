
// Import Rocket Macros
use rocket::get;
use rocket::launch;
use rocket::routes;

use rocket::Response;
use rocket::http::Header as Httpheader;
use rocket::http::{CookieJar, Cookie, SameSite};
use rocket::State;

use rocket::request::{self, Outcome, Request, FromRequest};

use rocket::fairing::{Info, Fairing, Kind};

// import macros for json handling
use serde::{Serialize, Deserialize};

// import file operations
use std::fs;
use std::path::Path;

// import hashing
use sha256::try_digest;

// for Basic Auth
use http_auth_basic::{Credentials, AuthBasicError};

// path of Config file
const CONFIG_FILE: &str = "config.json";

// Config file structure
#[derive(Serialize, Deserialize, Debug)]
struct Configuration {
    users_file: String,
}

// Structure of user
#[derive(Serialize, Deserialize, Debug)]
struct User {
    username: String,
    password_hash: String,
}


#[derive(Debug)]
enum AuthError {
    Missing,
    Invalid,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for User {
    type Error = AuthError;

    async fn from_request(request: &'r Request<'_>) -> request::Outcome<Self, Self::Error> {

        // Check for authentication cookie
        let token = request.cookies().get("rustdrive_token").map(|c| c.value());
        match token {
            Some(token) => println!("Cookie token: {:#?}", token),
            None => println!("Cookie token: not found"),
        }

        // Check for athentication Header
        match request.headers().get_one("Authorization") {
            None => println!("Header: no auth header"),
            Some(header) if header.starts_with("Bearer ")  => println!("Header: {:#?}", token),
            Some(header) if header.starts_with("Basic ")  => {
                let basic_creds = Credentials::from_header(header.to_string());
                println!("Header: {:#?}", basic_creds);
            }
            Some(_) => println!("Header: invalid auth header"),
        }

        Outcome::Success(User {username:"soraxem".to_string() , password_hash: "test".to_string() })
    }
}

// hash the users File
#[get("/users-hash")]
async fn users_hash(config: &State<Configuration>) -> String {
    
    let input = Path::new(&config.users_file);
    let hash = try_digest(input).unwrap();

    format!("{:#?}", hash)
}

#[get("/cookie-test")]
async fn cookie_test(jar: &CookieJar<'_>) -> String {
    
    jar.add(("message", "hello!"));

    let cookie = Cookie::build(("rustdrive_token", "testtoken"))
        .path("/")
        .secure(true)
        .same_site(SameSite::Lax);

    jar.add(cookie);

    format!("Cookie was set")
}

// Test the Authentication
#[get("/auth-test")]
async fn auth_test(user: User) -> String {
    
    format!("{:#?}", user)
}


#[launch]
async fn rocket() -> _ {
    
    // Load the Configuration file
    let json_data = fs::read_to_string(CONFIG_FILE).unwrap();
    let config: Configuration = serde_json::from_str(&json_data).unwrap();

    rocket::build()
        .attach(CORS)
        .mount("/", routes![auth_test, users_hash, cookie_test])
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