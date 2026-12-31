from ipaddress import ip_address
from urllib.parse import urlsplit

from flask import Flask, render_template, request

app = Flask(__name__)

SUSPICIOUS_WORDS = (
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "free",
    "bank",
    "password",
)


def get_hostname(url):
    """Get the domain part of a URL without opening the URL."""
    url_to_parse = url if "://" in url else f"//{url}"

    try:
        return urlsplit(url_to_parse).hostname or ""
    except ValueError:
        # Some malformed addresses, such as broken IPv6 URLs, cannot be parsed.
        return ""


def check_url(url):
    """Return a risk score, simple warnings, and a result label."""
    warnings = []
    # Read the domain from the text only; this does not connect to the website.
    hostname = get_hostname(url)
    lower_url = url.lower()

    if len(url) > 75:
        warnings.append("The URL is longer than 75 characters.")

    if "@" in url:
        warnings.append("The URL contains an @ symbol.")

    try:
        ip_address(hostname)
        uses_ip_address = True
    except ValueError:
        uses_ip_address = False

    if uses_ip_address:
        warnings.append("The address uses an IP number instead of a domain name.")

    if hostname.count("-") > 3:
        warnings.append("The domain name contains more than 3 hyphens.")

    if url.count(".") > 4:
        warnings.append("The URL contains more than 4 dots.")

    found_words = [word for word in SUSPICIOUS_WORDS if word in lower_url]
    if found_words:
        words = ", ".join(found_words)
        warnings.append(f"The URL contains suspicious word(s): {words}.")

    if lower_url.startswith("http://"):
        warnings.append("The URL uses HTTP instead of HTTPS.")

    # Each warning rule adds one point to the score.
    score = len(warnings)

    # Turn the score into one of the three simple result labels.
    if score >= 4:
        result = "Dangerous"
    elif score >= 2:
        result = "Suspicious"
    else:
        result = "Safe"

    return score, warnings, result


@app.route("/", methods=["GET", "POST"])
def index():
    url = ""
    score = None
    warnings = []
    result = None
    error = None

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if not url:
            error = "Please paste a URL to check."
        else:
            score, warnings, result = check_url(url)

    return render_template(
        "index.html",
        url=url,
        score=score,
        warnings=warnings,
        result=result,
        error=error,
    )


if __name__ == "__main__":
    app.run(debug=True)
