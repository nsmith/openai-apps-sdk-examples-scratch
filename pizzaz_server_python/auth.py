"""OAuth 2.0 authentication implementation using Google."""

from __future__ import annotations

import logging
import secrets
import time
from typing import Optional

from authlib.integrations.starlette_client import OAuth, OAuthError
from itsdangerous import BadSignature, SignatureExpired, TimestampSigner
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from config import settings

# Set up logging
logger = logging.getLogger(__name__)
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

# In-memory storage for dynamically registered clients
# In production, use a proper database
REGISTERED_CLIENTS: dict[str, dict] = {

}

# In-memory storage for authorization codes
# In production, use a proper database with expiration
AUTHORIZATION_CODES: dict[str, dict] = {}

# Initialize OAuth
oauth = OAuth()
oauth.register(
    name="google",
    client_id=settings.google_client_id,
    client_secret=settings.google_client_secret,
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

# Session signer for secure cookies
signer = TimestampSigner(settings.secret_key)


class Session:
    """Simple session management using signed cookies."""

    @staticmethod
    def create_session_token(email: str) -> str:
        """Create a signed session token."""
        return signer.sign(email).decode("utf-8")

    @staticmethod
    def verify_session_token(token: str) -> Optional[str]:
        """Verify and extract email from session token."""
        try:
            email = signer.unsign(
                token.encode("utf-8"), max_age=settings.session_max_age
            ).decode("utf-8")
            return email
        except (BadSignature, SignatureExpired):
            return None


class AuthMiddleware(BaseHTTPMiddleware):
    """Middleware to protect routes with OAuth authentication."""

    # Routes that don't require authentication
    PUBLIC_PATHS = {
        "/auth/login",
        "/auth/callback",
        "/auth/register",
        "/auth/token",
        "/health",
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-authorization-server/mcp",
        "/.well-known/openid-configuration",
        "/.well-known/openid-configuration/mcp",
        "/mcp/.well-known/openid-configuration",
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    }

    async def dispatch(self, request: Request, call_next):
        """Check authentication for protected routes."""
        # Allow public paths
        path = request.url.path
        # Allow .well-known paths and specific auth paths (but not /auth/me)
        if path in self.PUBLIC_PATHS or path.startswith("/.well-known/"):
            return await call_next(request)

        # For SSE and messages endpoints, check auth but handle streaming properly
        is_sse_or_messages = path == "/sse" or path.startswith("/messages/")

        email = None

        # Check for Bearer token (OAuth 2.0)
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header[7:]  # Remove "Bearer " prefix
            email = Session.verify_session_token(token)

        # Fall back to session cookie
        if not email:
            session_token = request.cookies.get(settings.session_cookie_name)
            if session_token:
                email = Session.verify_session_token(session_token)

        # If no valid authentication found
        if not email:
            return JSONResponse(
                {"error": "Not authenticated", "login_url": f"{settings.base_url}/auth/login"},
                status_code=401,
            )

        # Check if email is allowed (if allowlist is configured)
        # Allow service accounts for OAuth flows (static, dynamic, and authorization code)
        is_service_account = (
            email == "mcp-service@system.local" or
            email.startswith("mcp-dynamic-") or
            email.startswith("mcp-oauth-")
        )
        if not is_service_account and settings.allowed_emails_list and email not in settings.allowed_emails_list:
            return JSONResponse(
                {"error": "Access denied for this email address"}, status_code=403
            )

        # Add user info to request state
        request.state.user_email = email

        # For SSE connections, we need to return the response directly without middleware processing
        # to avoid interfering with streaming
        response = await call_next(request)

        return response


async def login(request: Request):
    """Initiate OAuth login flow."""
    logger.info(f"=== LOGIN REQUEST ===")
    logger.info(f"Query params: {dict(request.query_params)}")
    logger.info(f"Headers: {dict(request.headers)}")

    # Check if there's a redirect_uri parameter (from OAuth client like OpenAI)
    client_redirect_uri = request.query_params.get("redirect_uri")
    client_id = request.query_params.get("client_id")

    if client_redirect_uri and client_id:
        logger.info(f"OAuth authorization request from client: {client_id}")
        logger.info(f"Redirect URI: {client_redirect_uri}")

        # This is an OAuth authorization request from a client
        # Validate that the client is registered
        if client_id not in REGISTERED_CLIENTS:
            logger.error(f"Client {client_id} not registered!")
            logger.info(f"Registered clients: {list(REGISTERED_CLIENTS.keys())}")
            return JSONResponse(
                {"error": "invalid_client", "error_description": "Client not registered"},
                status_code=400,
            )

        logger.info(f"Client {client_id} is registered, generating auth code")

        # Generate an authorization code
        auth_code = secrets.token_urlsafe(32)
        state = request.query_params.get("state", "")

        # Store the authorization code with client info
        AUTHORIZATION_CODES[auth_code] = {
            "client_id": client_id,
            "redirect_uri": client_redirect_uri,
            "created_at": time.time(),
            "scope": request.query_params.get("scope", "mcp"),
        }

        logger.info(f"Generated auth code: {auth_code[:20]}...")
        logger.info(f"Stored codes count: {len(AUTHORIZATION_CODES)}")
        logger.info(f"Redirecting to: {client_redirect_uri}")

        # Redirect back to the client with the authorization code
        return RedirectResponse(
            f"{client_redirect_uri}?code={auth_code}&state={state}"
        )

    logger.info("Normal Google OAuth flow for browser-based login")
    # Normal Google OAuth flow for browser-based login
    redirect_uri = f"{settings.base_url}/auth/callback"
    return await oauth.google.authorize_redirect(request, redirect_uri)


async def callback(request: Request):
    """Handle OAuth callback and create session."""
    try:
        token = await oauth.google.authorize_access_token(request)
    except OAuthError as error:
        return JSONResponse(
            {"error": f"OAuth error: {error.error}"}, status_code=400
        )

    # Get user info
    user_info = token.get("userinfo")
    if not user_info:
        return JSONResponse({"error": "Failed to get user info"}, status_code=400)

    email = user_info.get("email")
    if not email:
        return JSONResponse({"error": "Email not provided by OAuth"}, status_code=400)

    # Check email allowlist
    if settings.allowed_emails_list and email not in settings.allowed_emails_list:
        return JSONResponse(
            {
                "error": "Access denied",
                "message": f"Email {email} is not authorized to access this service",
            },
            status_code=403,
        )

    # Create session
    session_token = Session.create_session_token(email)

    # Create response with session cookie
    response = JSONResponse(
        {
            "success": True,
            "message": "Authentication successful",
            "user": {"email": email, "name": user_info.get("name")},
        }
    )

    response.set_cookie(
        key=settings.session_cookie_name,
        value=session_token,
        max_age=settings.session_max_age,
        httponly=True,
        secure=True,  # Requires HTTPS
        samesite="lax",
    )

    return response


async def logout(request: Request):
    """Logout and clear session."""
    response = JSONResponse({"success": True, "message": "Logged out successfully"})
    response.delete_cookie(settings.session_cookie_name)
    return response


async def me(request: Request):
    """Get current user info."""
    email = getattr(request.state, "user_email", None)
    if not email:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    return JSONResponse({"email": email})


async def token(request: Request):
    """OAuth 2.0 token endpoint for authorization code and client credentials grants."""
    try:
        logger.info("=== TOKEN REQUEST ===")
        logger.info(f"Headers: {dict(request.headers)}")

        form = await request.form()
        logger.info(f"Form data: {dict(form)}")

        grant_type = form.get("grant_type")
        logger.info(f"Grant type: {grant_type}")

        # Extract client credentials from either form data or Basic Auth header
        client_id = form.get("client_id")
        client_secret = form.get("client_secret")

        logger.info(f"Client ID from form: {client_id}")
        logger.info(f"Client secret from form: {'***' if client_secret else None}")

        # Check for Basic Authentication in header
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Basic "):
            logger.info("Found Basic Auth header")
            import base64
            try:
                decoded = base64.b64decode(auth_header[6:]).decode("utf-8")
                basic_client_id, basic_client_secret = decoded.split(":", 1)
                logger.info(f"Basic Auth client_id: {basic_client_id}")
                logger.info(f"Basic Auth client_secret: {'***'}")
                client_id = client_id or basic_client_id
                client_secret = client_secret or basic_client_secret
            except Exception as e:
                logger.error(f"Failed to parse Basic Auth: {e}")

        logger.info(f"Final client_id: {client_id}")
        logger.info(f"Final client_secret: {'***' if client_secret else None}")

        if grant_type == "authorization_code":
            # Handle authorization code flow
            logger.info("Handling authorization_code grant")
            code = form.get("code")
            redirect_uri = form.get("redirect_uri")

            logger.info(f"Code: {code[:20] if code else None}...")
            logger.info(f"Redirect URI: {redirect_uri}")

            if not code:
                logger.error("Missing authorization code")
                return JSONResponse(
                    {"error": "invalid_request", "error_description": "Missing code"},
                    status_code=400,
                )

            # Validate the authorization code
            logger.info(f"Looking for code in stored codes (count: {len(AUTHORIZATION_CODES)})")
            logger.info(f"Stored codes: {[c[:20] + '...' for c in AUTHORIZATION_CODES.keys()]}")

            if code not in AUTHORIZATION_CODES:
                logger.error(f"Authorization code not found: {code[:20]}...")
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "Invalid authorization code"},
                    status_code=400,
                )

            code_data = AUTHORIZATION_CODES[code]
            logger.info(f"Found code data: {code_data}")

            # Validate client
            if code_data["client_id"] != client_id:
                logger.error(f"Client mismatch: code for {code_data['client_id']}, request from {client_id}")
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": f"Code was issued to {code_data['client_id']}, not {client_id}"},
                    status_code=400,
                )

            logger.info("Client ID matches")

            # Validate client credentials (skip for hardcoded OpenAI client)
            if client_id != "mcp_wz0nhpdZ7V6nXvSysxNS0Q":
                logger.info(f"Validating credentials for {client_id}")
                if client_id in REGISTERED_CLIENTS and client_secret:
                    stored_client = REGISTERED_CLIENTS[client_id]
                    if stored_client["client_secret"] != client_secret:
                        logger.error("Client secret mismatch")
                        return JSONResponse(
                            {"error": "invalid_client", "error_description": "Invalid client credentials"},
                            status_code=401,
                        )
                    logger.info("Client credentials valid")
            else:
                logger.info("Skipping credential validation for hardcoded OpenAI client")

            # Check code expiration (5 minutes)
            age = time.time() - code_data["created_at"]
            logger.info(f"Code age: {age} seconds")
            if age > 300:
                logger.error(f"Code expired (age: {age}s)")
                del AUTHORIZATION_CODES[code]
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "Authorization code expired"},
                    status_code=400,
                )

            # Code is valid - remove it (one-time use)
            logger.info("Code is valid, removing from storage")
            del AUTHORIZATION_CODES[code]

            # Create an access token
            client_identifier = f"mcp-oauth-{client_id}"
            logger.info(f"Creating access token for: {client_identifier}")
            access_token = Session.create_session_token(client_identifier)
            logger.info(f"Access token created: {access_token[:20]}...")

            response = {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": settings.session_max_age,
                "scope": code_data.get("scope", "mcp"),
            }
            logger.info(f"Returning token response: {response}")
            return JSONResponse(response)

        elif grant_type == "client_credentials":
            # Handle client credentials flow (for MCP server-to-server)
            client_id = form.get("client_id")
            client_secret = form.get("client_secret")

            # Check if it's a dynamically registered client
            if client_id in REGISTERED_CLIENTS:
                registered_client = REGISTERED_CLIENTS[client_id]
                if registered_client["client_secret"] != client_secret:
                    return JSONResponse(
                        {"error": "invalid_client", "error_description": "Invalid client credentials"},
                        status_code=401,
                    )
                client_identifier = f"mcp-dynamic-{client_id}"
            # Fall back to Google OAuth credentials
            elif client_id == settings.google_client_id and client_secret == settings.google_client_secret:
                client_identifier = "mcp-service@system.local"
            else:
                return JSONResponse(
                    {"error": "invalid_client", "error_description": "Invalid client credentials"},
                    status_code=401,
                )

            # Create an access token
            access_token = Session.create_session_token(client_identifier)

            return JSONResponse(
                {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": settings.session_max_age,
                    "scope": "mcp",
                }
            )

        else:
            return JSONResponse(
                {"error": "unsupported_grant_type", "error_description": f"Grant type {grant_type} not supported"},
                status_code=400,
            )

    except Exception as e:
        return JSONResponse(
            {"error": "server_error", "error_description": str(e)},
            status_code=500,
        )


async def register_client(request: Request):
    """Dynamic Client Registration endpoint (RFC 7591)."""
    try:
        # Parse the registration request
        body = await request.json()

        # Extract client metadata
        client_name = body.get("client_name", "MCP Client")
        redirect_uris = body.get("redirect_uris", [])
        grant_types = body.get("grant_types", ["client_credentials"])
        token_endpoint_auth_method = body.get("token_endpoint_auth_method", "client_secret_post")

        # Generate client credentials
        client_id = f"mcp_{secrets.token_urlsafe(16)}"
        client_secret = secrets.token_urlsafe(32)
        client_id_issued_at = int(time.time())

        # Store the client registration
        REGISTERED_CLIENTS[client_id] = {
            "client_id": client_id,
            "client_secret": client_secret,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "grant_types": grant_types,
            "token_endpoint_auth_method": token_endpoint_auth_method,
            "client_id_issued_at": client_id_issued_at,
        }

        # Return client information (RFC 7591)
        return JSONResponse(
            {
                "client_id": client_id,
                "client_secret": client_secret,
                "client_id_issued_at": client_id_issued_at,
                "client_secret_expires_at": 0,  # 0 means it never expires
                "client_name": client_name,
                "redirect_uris": redirect_uris,
                "grant_types": grant_types,
                "token_endpoint_auth_method": token_endpoint_auth_method,
            },
            status_code=201,
        )

    except Exception as e:
        return JSONResponse(
            {"error": "invalid_client_metadata", "error_description": str(e)},
            status_code=400,
        )
