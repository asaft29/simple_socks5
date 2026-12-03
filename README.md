# simple_socks5

[![Crates.io](https://img.shields.io/crates/v/simple_socks5.svg)](https://crates.io/crates/simple_socks5)
[![Docs.rs](https://docs.rs/simple_socks5/badge.svg)](https://docs.rs/simple_socks5)
[![CI](https://github.com/asaft29/simple_socks5/actions/workflows/test.yml/badge.svg)](https://github.com/asaft29/simple_socks5/actions/workflows/test.yml)
[![Codecov](https://codecov.io/gh/asaft29/simple_socks5/graph/badge.svg)](https://codecov.io/gh/asaft29/simple_socks5)

`simple_socks5` is a lightweight, asynchronous Rust library that makes it easy
to run a SOCKS5 proxy server, following
[RFC 1928](https://www.rfc-editor.org/rfc/rfc1928) and
[RFC 1929](https://www.rfc-editor.org/rfc/rfc1929).

It is designed to be used **with web browsers as clients**, and has been
tested with Firefox and Chromium using both "No Authentication" and
"Username/Password" authentication.

## What is supported

- **`CONNECT`**: TCP relaying to any `IPv4`/`IPv6`/domain target.
- **`UDP ASSOCIATE`**: full UDP relaying per RFC 1928 sections 6 and 7:
  datagrams carry the section 7 header, only the associated client's
  datagrams are relayed, fragmented datagrams are dropped as the RFC
  prescribes, and the association ends with its TCP connection.
- **`BIND`**: answered with "command not supported".
- **Authentication**: `NO AUTH` and `USERNAME/PASSWORD` out of the box, and
  a trait for custom methods.
- **Access rules**: CIDR allow/deny lists (client- and target-side) with
  clear precedence semantics.
- **Pluggable DNS**: a `Resolver` trait; the default uses tokio's async
  `lookup_host`.
- **Framing done right**: messages are read with exact lengths, so
  segments split across TCP reads are reassembled instead of rejected.

## Examples

Two minimal proxy servers are included in the repository, one per data
plane:

```bash
cargo run --example tcp_server --release   # TCP CONNECT
cargo run --example udp_server --release   # UDP ASSOCIATE
```

Point a SOCKS5-capable client (for example a browser) at `127.0.0.1:1080`,
or try it from the command line:

```bash
curl -x socks5h://127.0.0.1:1080 http://example.com
```

## How to use

Add this to your `Cargo.toml`:

```toml
[dependencies]
simple_socks5 = "0.2"
```

Then build a server around a [`DefaultHandler`]:

```rust,no_run
use std::sync::Arc;

use simple_socks5::{DefaultHandler, Socks5, error::SocksError};

#[tokio::main]
async fn main() -> Result<(), SocksError> {
    let mut handler = DefaultHandler::new();

    // Pick authentication: no auth, username/password, or both.
    handler.no_auth();
    // handler.userpass(|u, p| u == "admin" && p == "admin");

    // Optionally restrict who may use the proxy, or which targets they
    // may reach, with CIDR rules:
    // handler.client_access().insert_allow(["127.0.0.0/8".parse()?]);
    // handler.target_access().insert_deny(["10.0.0.0/8".parse()?]);

    let server = Arc::new(Socks5::bind("127.0.0.1:1080", handler).await?);

    loop {
        let (mut client, addr) = server.accept().await?;
        let server = Arc::clone(&server);

        tokio::spawn(async move {
            let _ = server.serve_connection(&mut client, addr).await;
        });
    }
}
```

`serve_connection` runs the whole engine: negotiation, authentication,
policy, resolution and relaying, for `CONNECT` and `UDP ASSOCIATE` alike.

## Extending the server

The engine is generic over a [`Socks5Handler`]: a
[pingora](https://github.com/cloudflare/pingora)-style set of lifecycle
phases (`authenticate`, `authorize`, `resolve`), each with a working
default. Implement the trait to take over any decision, and use its
associated `CTX` type as a per-connection scratchpad that phases of the
same connection share without locks:

```rust
impl Socks5Handler for MyHandler {
    type CTX = MyConnState;
    // ...
}
```

Smaller extension points, usable on their own or inside a handler:

- [`Authenticator`]: a custom authentication method (RFC 1928 leaves
  `0x03..=0x7F` for IANA-assigned methods and `0x80..=0xFE` for private
  ones; register yours with `handler.add_auth(...)`).
- [`AccessControl`]: the CIDR rule set behind the default `authorize`
  phase.
- [`Resolver`]: swap in caching, blocklists or a specific DNS stack.

## Standards

- **Strict clippy, enforced in CI**: warnings are denied, including a deny
  tier for `indexing_slicing`, `unwrap_used`, `expect_used`, `panic` and
  `todo`: the code avoids indexing, unwraps and panics entirely.
- **rustfmt** formatting is checked on every push.
- **MSRV**: Rust 1.85, verified in CI alongside beta and nightly toolchains.
- **Tests**: unit, integration and doctests run on every push, on Linux,
  macOS and Windows.
