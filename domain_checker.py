
import ssl
import socket
import whois
import ipaddress

from datetime import datetime, timezone
from urllib.parse import urlparse


def get_domain(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname

    if not domain:
        raise ValueError("Invalid website URL")

    domain = domain.lower().rstrip(".")

    try:
        ipaddress.ip_address(domain)
        raise ValueError("IP addresses are not supported")
    except ValueError as error:
        if str(error) == "IP addresses are not supported":
            raise

    if "." not in domain or " " in domain:
        raise ValueError("Invalid domain name")

    return domain


def check_domain_age(url):
    domain = get_domain(url)

    try:
        info = whois.whois(domain)
        creation_date = info.creation_date

        if isinstance(creation_date, list):
            dates = [d for d in creation_date if d]
            creation_date = min(dates) if dates else None

        if not creation_date:
            raise ValueError("Registration date unavailable")

        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(
                tzinfo=timezone.utc
            )

        today = datetime.now(timezone.utc)

        if creation_date > today:
            raise ValueError("Invalid registration date")

        days = (today - creation_date).days
        years = days // 365

        return {
            "status": "Registered",
            "registered_on": creation_date.strftime("%d-%m-%Y"),
            "age": f"{years} years ({days} days)"
        }

    except Exception:
        return {
            "status": "Unavailable",
            "registered_on": "Not available",
            "age": "Could not verify domain age"
        }


def check_ssl(url):
    domain = get_domain(url)

    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (domain, 443), timeout=7
        ) as sock:

            with context.wrap_socket(
                sock, server_hostname=domain
            ) as secure_sock:

                certificate = secure_sock.getpeercert()

        expiry = datetime.strptime(
            certificate["notAfter"],
            "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        remaining = (
            expiry - datetime.now(timezone.utc)
        ).days

        issuer_data = certificate.get("issuer", [])
        issuer_parts = []

        for group in issuer_data:
            for key, value in group:
                issuer_parts.append(f"{key}: {value}")

        issuer = ", ".join(issuer_parts)

        if remaining < 0:
            status = "Expired"
        elif remaining <= 30:
            status = "Expiring Soon"
        else:
            status = "Valid"

        return {
            "status": status,
            "issuer": issuer or "Not available",
            "expiry": expiry.strftime("%d-%m-%Y"),
            "days_remaining": remaining,
            "message": "SSL certificate verified successfully."
        }

    except Exception:
        return {
            "status": "Unavailable",
            "issuer": "Not available",
            "expiry": "Not available",
            "days_remaining": "Not available",
            "message": "SSL certificate could not be verified."
        }


def check_domain_security(url):
    domain = get_domain(url)

    return {
        "url": url,
        "domain": domain,
        "domain_age": check_domain_age(url),
        "ssl": check_ssl(url)
    }
