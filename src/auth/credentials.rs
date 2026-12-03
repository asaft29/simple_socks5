//! The `USERNAME/PASSWORD` authentication method (RFC 1929).

use async_trait::async_trait;

use super::reply::AuthStatus;
use super::{AuthError, Authenticator};
use crate::msg::method::{FixedMethod, Method};
use crate::tcp::SocksStream;
use crate::tcp::handshake;

/// Decides whether a username/password pair is valid.
///
/// Any closure `Fn(&str, &str) -> bool` implements this trait, so validators
/// can be plain closures:
///
/// ```
/// use simple_socks5::auth::Authenticator;
/// use simple_socks5::auth::credentials::UserPass;
///
/// let auth = UserPass::new(|u: &str, p: &str| u == "admin" && p == "s3cret");
/// assert_eq!(auth.method().to_u8(), 0x02);
/// ```
pub trait CredentialValidator: Send + Sync {
    /// Returns `true` when the credentials are accepted.
    fn validate(&self, username: &str, password: &str) -> bool;
}

impl<F> CredentialValidator for F
where
    F: Fn(&str, &str) -> bool + Send + Sync,
{
    fn validate(&self, username: &str, password: &str) -> bool {
        self(username, password)
    }
}

/// The `USERNAME/PASSWORD` method (RFC 1929 `X'02'`).
///
/// Reads the client's [`AuthRequest`](crate::auth::request::AuthRequest)
/// and accepts or rejects it according to the wrapped
/// [`CredentialValidator`].
pub struct UserPass<V> {
    validator: V,
}

impl<V> UserPass<V>
where
    V: CredentialValidator,
{
    /// Creates a `USERNAME/PASSWORD` authenticator backed by `validator`.
    pub fn new(validator: V) -> Self {
        Self { validator }
    }
}

#[async_trait]
impl<V> Authenticator for UserPass<V>
where
    V: CredentialValidator,
{
    fn method(&self) -> Method {
        Method::Fixed(FixedMethod::UsePass)
    }

    async fn authenticate(&self, stream: &mut dyn SocksStream) -> Result<(), AuthError> {
        let request = handshake::read_auth_request(stream).await?;

        if self.validator.validate(&request.uname, &request.passwd) {
            handshake::send_auth_reply(stream, AuthStatus::Success).await?;
            Ok(())
        } else {
            handshake::send_auth_reply(stream, AuthStatus::Failure).await?;
            Err(AuthError::Failed("invalid credentials".into()))
        }
    }
}
