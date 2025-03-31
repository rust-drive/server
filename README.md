# cloud

This project with a (currently) rather uncreative name aims to create a intuitive cloud.

I host a nextcloud, but some of my clients are confused over the loads of options they have. Just to look at a files details there are multible tabs and options. So i decided that it is time again for a Project. It propably only will be for learning purposes.

## Development

For development please use the designated Repository.
<https://github.com/rust-drive/rustdrive-dev>

## Applications

There has to be a way to load applications seperate to each other and still work.

Is Logging in a Application as well?

How can i integrate different application frameworks or environments? (React, Wasm, or Puter)
-> How is Puter doing this?

Is Iframing Possible?

My Favourite system would be to Change the current system up, so it is built as a static website, and thus automatically navigateable by the Browser History. This requires that the paths will be changed, so they are build with get attributes instead of real Paths. 

## Vision

- Self explaning GUI
- Easy Horizontal Scaling with Docker
- Performant on low end hardware, Raspberry & Risc-V
- Desktop Application
- Mobile Application
- Multiple Instances on 1 System
- Encryption of files
- Abillity to install apps from repos
- Abillity to install apps on a per-user basis

## Deployment Concept

Concept on how deployment and development can be simple and nice.

To use the software on your own Server, you simply have to run the docker-compose file.

```mermaid
graph TD
    subgraph deployment-compose.yml
        Cloud
        Postgres
    end
    
```

Because you don not want tu build a container for every small change, the cloud shall be run with cargo.

```mermaid
graph TD
    Source --->|mount| Cloud
    subgraph development-compose.yml
        Cloud
        Postgres
        Adminer
    end
  
```

## Frontent System

Login Flow is currently built like this.

```mermaid
graph LR
    open-app --> bearer-exists{"Bearer Exists?"}

    bearer-exists --"No"-->
    login["Load Login Screen"] -->
    get-bearer["Get Token"] -->
    load-app

    bearer-exists --"Yes"--> load-app
```

## Currently Working On

Files Backend

## roadmap

Frontend

- [ ] Build routing system
- [ ] Create resource hierarchy
- [x] Implement loading and unloading of different apps
- [x] Create File inspector layout
- [ ] Build a file handeling system

Backend

- [ ] Build dummy responses for testing
- [x] Find a suitable Database
- [x] Introduce authentication
