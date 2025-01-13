FROM rust

ENV ROCKET_ADDRESS=0.0.0.0
ENV ROCKET_PORT=8080

EXPOSE 8080

ADD app /app/app
ADD src /app/src
ADD Cargo.toml /app
WORKDIR /app

RUN cargo build
CMD ["cargo", "run"]