import base64
import glob
import os
import re
from datetime import timedelta

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
CLIENT_FILE = "client_secret.json"
TOKEN_DIR = "tokens"          # one token file per connected account
LEGACY_TOKEN = "token.json"   # old single-account token


def _token_path(email):
    safe = re.sub(r"[^A-Za-z0-9_.@-]", "_", email.lower())
    return os.path.join(TOKEN_DIR, f"{safe}.json")


def list_accounts():
    """Return the Gmail accounts that have been connected."""
    if not os.path.isdir(TOKEN_DIR):
        return []
    return sorted(os.path.splitext(os.path.basename(p))[0]
                  for p in glob.glob(os.path.join(TOKEN_DIR, "*.json")))


def connect_account():
    """Open the browser so the user signs in with their own Google account.

    Saves a token for that account and returns its email address.
    """
    flow = InstalledAppFlow.from_client_secrets_file(CLIENT_FILE, SCOPES)
    creds = flow.run_local_server(port=0)
    service = build("gmail", "v1", credentials=creds)
    email = service.users().getProfile(userId="me").execute()["emailAddress"].lower()
    os.makedirs(TOKEN_DIR, exist_ok=True)
    with open(_token_path(email), "w") as f:
        f.write(creds.to_json())
    return email


def remove_account(email):
    """Disconnect an account by deleting its saved token."""
    path = _token_path(email)
    if os.path.exists(path):
        os.remove(path)


def get_service(email=None):
    """Connect to Gmail for a given account.

    Without an email, use the first connected account, or the legacy token.json.
    """
    if email:
        path = _token_path(email)
    else:
        accounts = list_accounts()
        if accounts:
            path = _token_path(accounts[0])
        elif os.path.exists(LEGACY_TOKEN):
            path = LEGACY_TOKEN
        else:
            raise RuntimeError("No Gmail account is connected yet. Use Connect Gmail.")

    if not os.path.exists(path):
        raise RuntimeError(f"Account {email} is not connected.")

    creds = Credentials.from_authorized_user_file(path, SCOPES)
    if not creds.valid:
        if creds.expired and creds.refresh_token:
            try:
                creds.refresh(Request())
                with open(path, "w") as f:
                    f.write(creds.to_json())
            except Exception:
                raise RuntimeError(
                    "Login for this account has expired. Remove it and connect it again.")
        else:
            raise RuntimeError(
                "Login for this account is not valid. Remove it and connect it again.")
    return build("gmail", "v1", credentials=creds)


def get_account_email(service):
    return service.users().getProfile(userId="me").execute()["emailAddress"]


def date_query(start_date, end_date, base="in:inbox"):
    """Build a Gmail search query for a date range (both end dates included)."""
    after = start_date.strftime("%Y/%m/%d")
    # Gmail's "before:" is exclusive, so add one day to include the end date
    before = (end_date + timedelta(days=1)).strftime("%Y/%m/%d")
    return f"{base} after:{after} before:{before}"


def estimate_count(service, query):
    """Return Gmail's estimate of how many emails match the query."""
    res = service.users().messages().list(
        userId="me", q=query, maxResults=1).execute()
    return int(res.get("resultSizeEstimate", 0))


def fetch_recent_raw(service, max_results=10, query="in:inbox"):
    """Return a list of (message_id, raw_bytes). Handles more than 100 via paging."""
    ids = []
    page_token = None
    while len(ids) < max_results:
        res = service.users().messages().list(
            userId="me", q=query,
            maxResults=min(100, max_results - len(ids)),
            pageToken=page_token).execute()
        ids += [m["id"] for m in res.get("messages", [])]
        page_token = res.get("nextPageToken")
        if not page_token:
            break

    out = []
    for mid in ids:
        msg = service.users().messages().get(
            userId="me", id=mid, format="raw").execute()
        out.append((mid, base64.urlsafe_b64decode(msg["raw"])))
    return out