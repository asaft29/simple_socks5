//! Connection lifecycle extension points.
//!
//! [`Socks5Handler`] is the pingora-style phase trait injected into every
//! connection the server handles: each phase has a working default, and
//! `CTX` is a per-connection scratchpad (created by
//! [`Socks5Handler::new_ctx`]) that lets the phases of one connection share
//! state without locks.
//!
//! [`DefaultHandler`] is the composition used when no custom handler is
//! configured: an [`Authenticator`](crate::auth::Authenticator) registry,
//! [`AccessControl`] rules and a pluggable
//! [`Resolver`](crate::resolver::Resolver).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::access::AccessControl;
use crate::auth::credentials::{CredentialValidator, UserPass};
use crate::auth::{AuthError, Authenticator, NoAuth};
use crate::conn::reply::Rep;
use crate::parse::AddrPort;
use crate::resolver::{ResolveError, Resolver, TokioResolver};

/// Callbacks injected into the life of one client connection.
///
/// All phases receive `&mut CTX`, the per-connection state created by
/// [`Socks5Handler::new_ctx`] when the connection is accepted.
/// Implementations are `Send + Sync` and shared by every connection, so
/// per-connection state belongs on `CTX`, not on `Self`.
#[async_trait]
pub trait Socks5Handler: Send + Sync {
    /// Per-connection state threaded through every phase of one connection.
    type CTX: Send;

    /// Creates the per-connection context. Called once per connection.
    fn new_ctx(&self) -> Self::CTX;

    /// The authentication methods offered to clients, in preference order.
    ///
    /// The default [`Socks5Handler::authenticate`] phase negotiates over
    /// this list.
    fn authenticators(&self) -> &[Arc<dyn Authenticator>];

    /// Phase: negotiate an authentication method and run its
    /// subnegotiation (RFC 1928 section 3).
    ///
    /// # Default
    ///
    /// Reads the client's offered methods, selects the first one also
    /// present in [`Socks5Handler::authenticators`], informs the client and
    /// runs the chosen method's
    /// [`authenticate`](Authenticator::authenticate). With no match the
    /// client is told `NO ACCEPTABLE METHODS` (`X'FF'`) and the connection
    /// fails.
    ///
    /// # Errors
    ///
    /// An [`AuthError`] terminates the connection.
    async fn authenticate<S>(
        &self,
        stream: &mut S,
        ctx: &mut Self::CTX,
    ) -> Result<crate::msg::method::Method, AuthError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let _ = ctx;
        crate::tcp::handshake::negotiate(stream, self.authenticators()).await
    }

    /// Phase: decide whether `client` may reach `target`.
    ///
    /// # Default
    ///
    /// Everything is allowed; [`DefaultHandler`] overrides this with its
    /// [`AccessControl`] rules.
    ///
    /// # Errors
    ///
    /// The returned [`Rep`] is sent to the client verbatim (typically
    /// [`Rep::ConnectionNotAllowed`]) and the connection is closed.
    async fn authorize(
        &self,
        client: SocketAddr,
        target: &AddrPort,
        ctx: &mut Self::CTX,
    ) -> Result<(), Rep> {
        let _ = (client, target, ctx);
        Ok(())
    }

    /// Phase: resolve a domain target to a socket address.
    ///
    /// # Default
    ///
    /// [`TokioResolver`] (tokio's async DNS support).
    ///
    /// # Errors
    ///
    /// A [`ResolveError`] fails the request.
    async fn resolve(
        &self,
        name: &str,
        port: u16,
        ctx: &mut Self::CTX,
    ) -> Result<SocketAddr, ResolveError> {
        let _ = ctx;
        TokioResolver.resolve(name, port).await
    }
}

/// The handler used by default: an authenticator registry, CIDR access
/// rules and a pluggable resolver.
///
/// Out of the box it offers no authentication methods (every client is
/// rejected) and permits every client and target. Register methods before
/// serving:
///
/// ```
/// use simple_socks5::DefaultHandler;
///
/// let mut handler = DefaultHandler::new();
/// handler.no_auth();
/// ```
pub struct DefaultHandler<R = TokioResolver>
where
    R: Resolver,
{
    authenticators: Vec<Arc<dyn Authenticator>>,
    client_access: AccessControl,
    target_access: AccessControl,
    resolver: R,
}

impl Default for DefaultHandler<TokioResolver> {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultHandler<TokioResolver> {
    /// Creates a handler with no authenticators, no access rules and tokio
    /// DNS.
    pub fn new() -> Self {
        Self {
            authenticators: Vec::new(),
            client_access: AccessControl::default(),
            target_access: AccessControl::default(),
            resolver: TokioResolver,
        }
    }
}

impl<R> DefaultHandler<R>
where
    R: Resolver,
{
    /// Registers an authentication method offered to clients.
    ///
    /// Registration order is the negotiation preference order.
    pub fn add_auth(&mut self, authenticator: impl Authenticator + 'static) -> &mut Self {
        self.authenticators.push(Arc::new(authenticator));
        self
    }

    /// Registers a pre-built (possibly shared) authentication method.
    pub fn add_shared_auth(&mut self, authenticator: Arc<dyn Authenticator>) -> &mut Self {
        self.authenticators.push(authenticator);
        self
    }

    /// Enables the `NO AUTHENTICATION REQUIRED` method (RFC 1928 `X'00'`).
    pub fn no_auth(&mut self) -> &mut Self {
        self.add_auth(NoAuth)
    }

    /// Enables the `USERNAME/PASSWORD` method (RFC 1929) with a validator.
    ///
    /// `validator` can be any closure taking the username and password:
    ///
    /// ```
    /// use simple_socks5::DefaultHandler;
    ///
    /// let mut handler = DefaultHandler::new();
    /// handler.userpass(|u: &str, p: &str| u == "admin" && p == "admin");
    /// ```
    pub fn userpass(&mut self, validator: impl CredentialValidator + 'static) -> &mut Self {
        self.add_auth(UserPass::new(validator))
    }

    /// The rules deciding which clients may use the proxy at all.
    pub fn client_access(&mut self) -> &mut AccessControl {
        &mut self.client_access
    }

    /// The rules deciding which targets clients may reach.
    ///
    /// Domain targets cannot be matched before they are resolved, so these
    /// rules only apply to IP targets; enforce domain policy by overriding
    /// [`Socks5Handler::authorize`].
    pub fn target_access(&mut self) -> &mut AccessControl {
        &mut self.target_access
    }

    /// Replaces the resolver used for domain targets.
    pub fn with_resolver<R2>(self, resolver: R2) -> DefaultHandler<R2>
    where
        R2: Resolver,
    {
        DefaultHandler {
            authenticators: self.authenticators,
            client_access: self.client_access,
            target_access: self.target_access,
            resolver,
        }
    }
}

#[async_trait]
impl<R> Socks5Handler for DefaultHandler<R>
where
    R: Resolver,
{
    type CTX = ();

    fn new_ctx(&self) {}

    fn authenticators(&self) -> &[Arc<dyn Authenticator>] {
        &self.authenticators
    }

    // The default `authenticate` phase already negotiates over the
    // registry, so it is inherited as-is.

    async fn authorize(
        &self,
        client: SocketAddr,
        target: &AddrPort,
        _ctx: &mut Self::CTX,
    ) -> Result<(), Rep> {
        if !self.client_access.permits(client.ip()) {
            return Err(Rep::ConnectionNotAllowed);
        }

        match target {
            AddrPort::V4(ip, _) => {
                if self.target_access.permits(IpAddr::V4(*ip)) {
                    Ok(())
                } else {
                    Err(Rep::ConnectionNotAllowed)
                }
            }
            AddrPort::V6(ip, _) => {
                if self.target_access.permits(IpAddr::V6(*ip)) {
                    Ok(())
                } else {
                    Err(Rep::ConnectionNotAllowed)
                }
            }
            // Domain targets are not decidable before resolution; see
            // `target_access`.
            AddrPort::Domain(..) => Ok(()),
        }
    }

    async fn resolve(
        &self,
        name: &str,
        port: u16,
        _ctx: &mut Self::CTX,
    ) -> Result<SocketAddr, ResolveError> {
        self.resolver.resolve(name, port).await
    }
}
