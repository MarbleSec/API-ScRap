#!/usr/bin/env python3
import argparse
import re
import ssl
import sys
import threading
import urllib.request
from queue import Queue, Empty
from concurrent.futures import ThreadPoolExecutor

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) "
    "Gecko/20100101 Firefox/133.0"
)

SECRETS_PATTERNS = [
    r'COGNITO_IDENTITY[A-Z0-9_]*:\s*"[^"]+"',
    r'(?P<key>CANDEX_[A-Z_]+):\s*"(?P<value>[^"]+)"',
    r'REACT_APP_[A-Z_]+:\s*"([^"]+)"',
    r'com\.amplify\.Cognito\.[a-z0-9-]+\.([a-zA-Z0-9]+)\.identityId',
    r'Basic [A-Za-z0-9+/]{15}',
    r'(xox[p|b|o|a]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32})',
    r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}',
    r"[f|F][a|A][c|C][e|E][b|B][o|O][o|O][k|K].{0,30}['\"\\s][0-9a-f]{32}['\"\\s]",
    r"[t|T][w|W][i|I][t|T][t|T][e|E][r|R].{0,30}['\"\\s][0-9a-zA-Z]{35,44}['\"\\s]",
    r"[h|H][e|E][r|R][o|O][k|K][u|U].{0,30}[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}",
    r"key-[0-9a-zA-Z]{32}",
    r"[0-9a-f]{32}-us[0-9]{1,2}",
    r"sk_live_[0-9a-z]{32}",
    r"[0-9A-Za-z_\-\+]{32}\.apps\.googleusercontent\.com",
    r"AIza[0-9A-Za-z\-_]{35}",
    r"6L[0-9A-Za-z\-_]{38}",
    r"ya29\.[0-9A-Za-z\-_]+",
    r"AKIA[0-9A-Z]{16}",
    r"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    r"s3\.amazonaws\.com[/]+|[a-zA-Z0-9_-]*\.s3\.amazonaws\.com",
    r"EAACEdEose0cBA[0-9A-Za-z]+",
    r"SK[0-9a-fA-F]{32}",
    r"AC[a-zA-Z0-9_\-]{32}",
    r"AP[a-zA-Z0-9_\-]{32}",
    r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}",
    r"sq0csp-[0-9A-Za-z\-_]{43}",
    r"sqOatp-[0-9A-Za-z\-_]{22}",
    r"sk_live_[0-9a-zA-Z]{24}",
    r"rk_live_[0-9a-zA-Z]{24}",
    r"[a-zA-Z0-9_-]*:[a-zA-Z0-9_\-]+@github\.com",
    r"-----BEGIN PRIVATE KEY-----[a-zA-Z0-9\S]{100,}-----END PRIVATE KEY-----",
    r"-----BEGIN RSA PRIVATE KEY-----[a-zA-Z0-9\S]{100,}-----END RSA PRIVATE KEY-----",
]

ENV_PATTERNS_RAW = [
    "zopim_account_key", "zhuliang_gh_token", "zensonatypepassword",
    "zendesk_api_token", "zendesk_api_key", "zendesk_token",
    "yt_server_api_key", "yt_partner_refresh_token", "yt_partner_client_secret",
    "yt_client_secret", "yt_api_key", "yt_account_refresh_token",
    "yt_account_client_secret", "yangshun_gh_token", "yangshun_gh_password",
    "www_googleapis_com", "wpt_ssh_private_key_base64", "wpt_ssh_connect",
    "wpt_report_api_key", "wpt_prepare_dir", "wpt_db_user", "wpt_db_password",
    "wporg_password", "wordpress_db_user", "wordpress_db_password",
    "watson_password", "wakatime_api_key", "vscetoken",
    "visual_recognition_api_key", "virustotal_apikey",
    "user_assets_secret_access_key", "user_assets_access_key_id",
    "urban_secret", "urban_master_secret", "urban_key",
    "unity_serial", "unity_password",
    "twitteroauthaccesstoken", "twitteroauthaccesssecret",
    "twitter_consumer_secret", "twitter_consumer_key",
    "twilio_token", "twilio_sid", "twilio_api_secret", "twilio_api_key",
    "travis_token", "travis_gh_token", "travis_api_token", "travis_access_token",
    "token_core_java", "thera_oss_access_key",
    "tesco_api_key", "surge_token", "surge_login",
    "stripe_public", "stripe_private", "strip_secret_key", "strip_publishable_key",
    "stormpath_api_key_secret", "stormpath_api_key_id",
    "starship_auth_token", "starship_account_sid",
    "sentry_key", "sentry_secret", "sentry_endpoint", "sentry_auth_token",
    "sendgrid_username", "sendgrid_password", "sendgrid_key", "sendgrid_api_key",
    "segment_api_key", "secretkey", "secretaccesskey", "secret_key_base",
    "sdr_token", "scrutinizer_token", "sauce_access_key",
    "salesforce_bulk_test_security_token", "salesforce_bulk_test_password",
    "sacloud_api", "sacloud_access_token_secret", "sacloud_access_token",
    "s3_user_secret", "s3_secret_key", "s3_key_assets", "s3_key_app_logs",
    "s3_bucket_name_assets", "s3_access_key_id", "s3_access_key",
    "rubygems_auth_token", "route53_access_key_id",
    "ropsten_private_key", "rinkeby_private_key", "rest_api_key",
    "repotoken", "release_token", "release_gh_token",
    "registry_secure", "refresh_token",
    "rabbitmq_password", "quip_token", "qiita_token",
    "pushover_token", "publish_secret", "publish_key", "publish_access",
    "prod_secret_key", "prod_password", "prod_access_key_id",
    "postgresql_pass", "postgresql_db", "postgres_env_postgres_password",
    "plugin_password", "plotly_apikey", "places_apikey", "places_api_key",
    "personal_secret", "personal_key", "percy_token",
    "paypal_client_secret", "parse_js_key", "pagerduty_apikey",
    "packagecloud_token", "ossrh_username", "ossrh_secret", "ossrh_password",
    "openwhisk_key", "onesignal_user_auth_key", "onesignal_api_key",
    "omise_skey", "omise_pubkey", "omise_pkey", "omise_key",
    "okta_oauth2_clientsecret", "okta_client_token",
    "object_store_creds", "object_storage_password",
    "oauth_token", "nuget_key", "nuget_apikey", "npm_token",
    "npm_secret_key", "npm_password", "npm_email", "npm_auth_token",
    "npm_api_token", "now_token", "ngrok_token", "ngrok_auth_token",
    "nexuspassword", "nexus_password", "netlify_api_key",
    "mysqlsecret", "mysqlmasteruser", "mysql_username", "mysql_user",
    "mysql_root_password", "mysql_password", "mysql_hostname", "mysql_database",
    "minio_secret_key", "minio_access_key",
    "mapboxaccesstoken", "mapbox_api_token", "mapbox_access_token",
    "manifest_app_url", "manifest_app_token",
    "mandrill_api_key", "mailgun_secret_api_key", "mailgun_pub_key",
    "mailgun_priv_key", "mailgun_password", "mailgun_apikey", "mailgun_api_key",
    "mailer_password", "mailchimp_key", "mailchimp_api_key",
    "magento_password", "magento_auth_username", "magento_auth_password",
    "linkedin_client_secret", "lighthouse_api_key",
    "kovan_private_key", "keystore_pass",
    "jwt_secret", "jdbc_mysql", "jdbc_host", "jdbc_databaseurl",
    "ios_docs_deploy_token", "internal_secrets",
    "hub_dxia2_password", "hockeyapp_token",
    "heroku_token", "heroku_email", "heroku_api_key",
    "gradle_signing_password", "gradle_publish_secret", "gradle_publish_key",
    "gpg_private_key", "gpg_passphrase", "google_private_key",
    "google_maps_api_key", "google_client_secret", "google_client_id",
    "google_client_email", "github_token", "github_repo",
    "github_release_token", "github_pwd", "github_password",
    "github_oauth_token", "github_key", "github_deployment_token",
    "github_client_secret", "github_auth_token", "github_api_token",
    "github_access_token", "git_token", "ghost_api_key",
    "gh_token", "gh_repo_token", "gh_oauth_token", "gh_oauth_client_secret",
    "gcs_bucket", "gcr_password", "gcloud_service_key", "gcloud_project",
    "ftp_username", "ftp_user", "ftp_pw", "ftp_password", "ftp_host",
    "fossa_api_key", "flickr_api_secret", "flickr_api_key",
    "flask_secret_key", "firebase_token", "firebase_key",
    "firebase_api_token", "file_password",
    "eureka_awssecretkey", "env_sonatype_password",
    "env_secret_access_key", "env_github_oauth_token",
    "encryption_password", "elasticsearch_password",
    "dropbox_oauth_bearer", "doordash_auth_token",
    "dockerhubpassword", "dockerhub_password", "docker_token",
    "docker_password", "docker_pass", "docker_key",
    "digitalocean_access_token", "deploy_user", "deploy_token",
    "deploy_password", "db_username", "db_user", "db_pw",
    "db_password", "db_host", "db_database", "db_connection",
    "datadog_app_key", "datadog_api_key",
    "database_username", "database_user", "database_port",
    "database_password", "database_name", "database_host",
    "cypress_record_key", "coveralls_token", "coveralls_api_token",
    "conversation_username", "conversation_password",
    "contentful_access_token", "consumerkey", "consumer_key",
    "conekta_apikey", "codecov_token", "codeclimate_repo_token",
    "codacy_project_token", "cocoapods_trunk_token",
    "clu_ssh_private_key_base64", "cloudinary_url",
    "cloudflare_email", "cloudflare_auth_key", "cloudflare_api_key",
    "cloudant_password", "cloudant_database",
    "client_secret", "cargo_token",
    "bx_username", "bx_password",
    "bucketeer_aws_secret_access_key", "bucketeer_aws_access_key_id",
    "browserstack_access_key", "bluemix_username", "bluemix_password",
    "bluemix_api_key", "bintraykey", "bintray_token", "bintray_key",
    "awssecretkey", "awsaccesskeyid", "aws_secret_key",
    "aws_secret_access_key", "aws_key", "aws_access_key_id", "aws_access_key",
    "auth0_client_secret", "auth_token",
    "artifacts_secret", "artifacts_bucket",
    "appclientsecret", "app_token", "apigw_access_token",
    "apiary_api_key", "api_secret", "api_key_secret", "api_key",
    "ansible_vault_password", "anaconda_token",
    "amazon_secret_access_key", "alicloud_secret_key", "alicloud_access_key",
    "algolia_search_key", "algolia_api_key", "algolia_admin_key",
    "admin_email", "account_sid", "access_token", "access_secret",
]


def build_env_patterns():
    pats = []
    for name in ENV_PATTERNS_RAW:
        parts = name.split("_")
        sep = r"[_\-]?"
        pattern_str = r"(?i)[\"']?" + sep.join(re.escape(p) for p in parts if p)
        pattern_str += r"[\"']?[^\S\r\n]*[=:][^\S\r\n]*[\"']?[\w-]+[\"']?"
        pats.append(pattern_str)
    return pats


ALL_PATTERNS = SECRETS_PATTERNS + build_env_patterns()


class ScannerEngine:
    def __init__(self):
        self.compiled = []
        for p in ALL_PATTERNS:
            try:
                self.compiled.append(re.compile(p))
            except re.error:
                pass

    def fetch(self, url, user_agent, cookie, timeout=10):
        if not url.startswith("http"):
            return "", "URL must contain 'http'"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url)
        req.add_header("User-Agent", user_agent)
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            return resp.read().decode("utf-8", errors="replace"), ""
        except Exception as e:
            return "", str(e)

    def scan_body(self, body, extra=None):
        found, seen = [], set()
        patterns = self.compiled + ([extra] if extra else [])
        for pattern in patterns:
            for m in pattern.finditer(body):
                secret = m.group(0)
                if secret in seen or len(secret.strip()) < 4:
                    continue
                seen.add(secret)
                found.append((secret, body.count("\n", 0, m.start()) + 1))
        return found


# ANSI colors
G = "\033[92m"   # green
R = "\033[91m"   # red
Y = "\033[93m"   # yellow
C = "\033[96m"   # cyan
D = "\033[90m"   # dim
W = "\033[0m"    # reset

print_lock = threading.Lock()
stats = {"done": 0, "found": 0, "total": 0}
stop_event = threading.Event()


def log(line):
    with print_lock:
        # clear the in-place progress line, print the real line, redraw counter
        print("\r" + " " * 100 + "\r", end="")
        print(line, flush=True)
        print(f"{D}[{stats['done']}/{stats['total']}] "
              f"{stats['found']} found{W}", end="", flush=True)


def status(msg):
    """Transient 'currently doing X' line, overwritten by next output."""
    with print_lock:
        print(f"\r{D}[*] {msg}{W}" + " " * 20, end="", flush=True)


def update_counter():
    with print_lock:
        print(f"\r{D}[{stats['done']}/{stats['total']}] "
              f"{stats['found']} found{W}" + " " * 20, end="", flush=True)


def worker(q, engine, args, extra, results):
    while not stop_event.is_set():
        try:
            url = q.get_nowait()
        except Empty:
            return
        status(f"fetching {url}")
        body, err = engine.fetch(url, args.ua, args.cookie, timeout=args.timeout)
        if err:
            log(f"{R}[-]{W} {url} {D}{err}{W}")
        else:
            try:
                hits = engine.scan_body(body, extra)
            except Exception as e:
                log(f"{R}[-]{W} {url} {D}scan error: {e}{W}")
                hits = []
            if hits:
                with print_lock:
                    stats["found"] += len(hits)
                for secret, line_no in hits:
                    short = secret[:120] + ("..." if len(secret) > 120 else "")
                    log(f"{G}[+]{W} {url} {Y}line {line_no}{W}  {short}")
                    results.append((url, short, line_no))
            elif args.verbose:
                log(f"{D}[ ] {url} - no secrets found{W}")
        with print_lock:
            stats["done"] += 1
        update_counter()
        q.task_done()

def banner():
    return r"""
          ▄       ▄    ▄▄▄▄        ▄       ▄       ▄       ▄       ▄
        ▄░░░▄   ▄░░░▄  ▀░░▀      ▄░░░▄   ▄░░░▄   ▄░░░▄   ▄░░░▄   ▄░░░▄
       ░░▀ ▀░░ ░░▀ ▀░░  ░░      ░░▀ ▀░░ ░░▀ ▀░░ ░░▀ ▀░░ ░░▀ ▀░░ ░░▀ ▀░░
       ▒▒   ▒▒ ▒▒   ▒▒  ▒▒      ▒▒   ▀▀ ▒▒   ▒▒ ▒▒   ▒▒ ▒▒   ▒▒ ▒▒   ▒▒
       ▓▓▓▓▓▓▓ ▓▓  ▄▓▓  ▓▓      ▀▓▓▄    ▓▓      ▓▓  ▄▓▓ ▓▓▓▓▓▓▓ ▓▓  ▄▓▓
       ▓▓   ▓▓ ▓▓▓▓▓▀   ▓▓        ▀▓▓▄  ▓▓      ▓▓▓▓▓▀  ▓▓   ▓▓ ▓▓▓▓▓▀
       ▒▒   ▒▒ ▒▒       ▒▒      ▄▄  ▀▒▒ ▒▒   ▒▒ ▒▒ ▀▒▒▄ ▒▒   ▒▒ ▒▒
       ░░   ░░ ░░       ░░      ░░▄ ▄░░ ░░▄ ▄░░ ░░   ░░ ░░   ░░ ░░
       ██   ██ ██      ▄██▄      ▀███▀   ▀███▀  ██   ██ ██   ██ ██
       ▀▀   ▀▀ ▀▀      ▀▀▀▀        ▀       ▀    ▀▀   ▀▀ ▀▀   ▀▀ ▀▀
====================================================================================
|By: MarbleSec     API Secrets Finder     Written In: Python3                   |
====================================================================================
|[!] Use With Caution And Only Use With Targets You Have Permissions To Test On |
------------------------------------------------------------------------------------
"""

def main():
    print (banner())
    parser = argparse.ArgumentParser(
        prog="apiscrap",
        description="Scan URLs for exposed secrets/API keys.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("urls", nargs="*", help="URLs to scan")
    parser.add_argument("-f", "--file", help="file with one URL per line")
    parser.add_argument("-t", "--threads", type=int, default=50, help="threads")
    parser.add_argument("-T", "--timeout", type=int, default=10, help="request timeout (s)")
    parser.add_argument("-u", "--ua", default=DEFAULT_UA, help="User-Agent")
    parser.add_argument("-c", "--cookie", default="", help="Cookie header")
    parser.add_argument("-r", "--regex", default="", help="extra regex to scan for")
    parser.add_argument("-o", "--output", default="", help="save hits to file")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show URLs with no findings")
    args = parser.parse_args()

    urls = list(args.urls)
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="replace") as f:
                urls += [line.strip() for line in f if line.strip()]
        except OSError as e:
            sys.exit(f"cannot read {args.file}: {e}")
    urls = [u for u in urls if u]
    if not urls:
        parser.error("no URLs given (pass them as arguments or use -f file.txt)")

    extra = None
    if args.regex:
        try:
            extra = re.compile(args.regex)
        except re.error as e:
            sys.exit(f"invalid regex: {e}")

    engine = ScannerEngine()
    stats["total"] = len(urls)

    print(f"{C}apiscrap{W} - {len(urls)} URLs, {args.threads} threads, "
          f"{len(engine.compiled)} patterns")
    print(f"{D}[*] starting scan...{W}")

    q = Queue()
    for u in urls:
        q.put(u)
    results = []

    try:
        with ThreadPoolExecutor(max_workers=min(args.threads, len(urls))) as pool:
            futures = [pool.submit(worker, q, engine, args, extra, results)
                       for _ in range(min(args.threads, len(urls)))]
            for f in futures:
                f.result()
    except KeyboardInterrupt:
        stop_event.set()
        print(f"\n\n{Y}[!] Stopped by user{W}")

    print(f"\n{C}Done:{W} {stats['done']}/{stats['total']} scanned, "
          f"{stats['found']} secrets found")

    if args.output and results:
        with open(args.output, "w", encoding="utf-8") as f:
            for url, secret, line_no in results:
                f.write(f"{url}\tline {line_no}\t{secret}\n")
        print(f"Saved {len(results)} hits to {args.output}")

if __name__ == "__main__":
    main()

