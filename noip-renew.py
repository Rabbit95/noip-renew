import argparse
import logging
import re
import sys
import time
from html.parser import HTMLParser
from sys import stdout

import pyotp
from selenium import webdriver
from selenium.common.exceptions import (NoSuchElementException,
                                        ElementNotInteractableException,
                                        StaleElementReferenceException,
                                        TimeoutException, WebDriverException)
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

from constants import HOST_URL, LOGIN_URL, SCREENSHOTS_PATH, USER_AGENT, OTP_LENGTH

# Set up logging
logger = logging.getLogger(__name__)

logFormatter = logging.Formatter(
    "%(name)-12s %(asctime)s %(levelname)-8s %(filename)s:%(funcName)s %(message)s"
)
consoleHandler = logging.StreamHandler(stdout)
consoleHandler.setFormatter(logFormatter)
logger.addHandler(consoleHandler)


class _DnsRecordParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.records = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        class_names = set((attributes.get("class") or "").split())
        if "zone-record" not in class_names:
            return

        host_match = re.search(
            r"\bhost=(\d+)\b", attributes.get("data-label") or "")
        zone = (attributes.get("data-zone") or "").strip().strip(".").lower()
        name = (attributes.get("data-name") or "").strip().lower()
        if not host_match or not zone or not name:
            return

        hostname = zone if name == "@" else f"{name}.{zone}"
        self.records.append({
            "host_id": host_match.group(1),
            "hostname": hostname,
            "zone": zone,
        })


def parse_dns_records(page_source):
    """Parse the current my.noip.com DNS Records page."""
    parser = _DnsRecordParser()
    parser.feed(page_source)
    pending_host_ids = set(
        re.findall(r"/ajax/host/(\d+)/touch", page_source))

    records = []
    seen_host_ids = set()
    for record in parser.records:
        host_id = record["host_id"]
        if host_id in seen_host_ids:
            continue
        seen_host_ids.add(host_id)
        records.append({
            **record,
            "need_confirm": host_id in pending_host_ids,
        })
    return records


class NoIPUpdater:
    def __init__(
        self,
        username: str,
        password: str,
        totp_secret: str,
        https_proxy: str = None,
    ):
        self.username = username
        self.password = password
        # Setup pages commonly group the Base32 key with spaces or dashes.
        self.totp_secret = "".join(
            character for character in totp_secret.strip().upper()
            if character not in " -")
        self.https_proxy = https_proxy
        self.browser = self._init_browser()

    def _init_browser(self, page_load_timeout: int = 90):
        # Setup browser options
        logger.debug("Initializing browser...")
        options = webdriver.ChromeOptions()
        # Avoids shared memory issues
        options.add_argument("disable-features=VizDisplayCompositor")
        options.add_argument("headless")  # Run in headless mode
        options.add_argument("no-sandbox")  # Bypass OS security model
        options.add_argument("window-size=1200x800")  # Set window size
        options.add_argument(f"user-agent={USER_AGENT}")  # Set user agent
        if self.https_proxy:
            options.add_argument("proxy-server=" + self.https_proxy)
        browser = webdriver.Chrome(options=options)
        logger.debug(f"Setting page load timeout to: {page_load_timeout}")
        browser.set_page_load_timeout(page_load_timeout)
        return browser

    def _fill_credentials(self):
        logger.info("Filling username and password...")
        ele_usr = WebDriverWait(self.browser, 30).until(
            EC.visibility_of_element_located((By.NAME, "username")))
        ele_pwd = WebDriverWait(self.browser, 30).until(
            EC.visibility_of_element_located((By.NAME, "password")))
        try:
            ele_usr.clear()
            ele_pwd.clear()
            ele_usr.send_keys(self.username)
            ele_pwd.send_keys(self.password)
        except (NoSuchElementException, ElementNotInteractableException,
                WebDriverException) as e:
            logger.error(
                f"Error filling credentials: {e}, element: {ele_usr or ele_pwd}")
            raise Exception(f"Failed while inserting credentials: {e}")

    def _solve_captcha(self):
        logger.info("Submitting login form...")
        try:
            if logger.level == logging.DEBUG:
                self.browser.save_screenshot(
                    f"{SCREENSHOTS_PATH}/captcha_screen.png")
            button = WebDriverWait(self.browser, 30).until(
                EC.presence_of_element_located(
                    (By.ID, "clogs-captcha-button")))
            # The site has sticky banners that can cover the lower part of the
            # login form. Scroll the button into view and invoke its click
            # handler directly so a banner cannot intercept the pointer event.
            self.browser.execute_script(
                "arguments[0].scrollIntoView({block: 'center'});", button)
            time.sleep(1)
            self.browser.execute_script("arguments[0].click();", button)
        except (NoSuchElementException, ElementNotInteractableException,
                WebDriverException, TimeoutException) as e:
            logger.error(f"Error submitting login form: {e}")
            raise Exception(f"Failed while submitting login form: {e}")

    def _fill_otp(self):
        logger.info("Filling OTP...")
        if logger.level == logging.DEBUG:
            self.browser.save_screenshot(f"{SCREENSHOTS_PATH}/otp_screen.png")
        pos = None
        try:
            WebDriverWait(self.browser, 30).until(
                EC.visibility_of_element_located((By.ID, "totp-input")))
            otp = pyotp.TOTP(self.totp_secret).now()
            inputs = WebDriverWait(self.browser, 10).until(
                lambda browser: browser.find_elements(
                    By.XPATH, '//*[@id="totp-input"]/input') or False)
            if len(inputs) != OTP_LENGTH:
                raise Exception(
                    f"Expected {OTP_LENGTH} OTP inputs, found {len(inputs)}")
            for pos in range(OTP_LENGTH):
                inputs[pos].send_keys(otp[pos])
        except (NoSuchElementException, ElementNotInteractableException,
                TimeoutException, WebDriverException) as e:
            logger.error(f"Error filling OTP code: {e}, position: {pos}")
            raise Exception(f"Failed while filling OTP: {e}")
        try:
            verify = WebDriverWait(self.browser, 10).until(
                EC.presence_of_element_located(
                    (By.XPATH, "//input[@value='Verify']")))
            self.browser.execute_script("arguments[0].click();", verify)
        except (NoSuchElementException, ElementNotInteractableException,
                TimeoutException, WebDriverException) as e:
            logger.error(f"Error clicking verify button: {e}")
            raise Exception(f"Failed while verifying OTP: {e}")
        try:
            def verification_finished(browser):
                try:
                    if "/2fa/verify" not in browser.current_url:
                        return True
                    body_text = browser.find_element(
                        By.TAG_NAME, "body").text
                    return "Invalid Code" in body_text or "Too Many" in body_text
                except (StaleElementReferenceException, WebDriverException):
                    return False

            WebDriverWait(self.browser, 30).until(verification_finished)
        except TimeoutException:
            raise Exception("Timed out waiting for the TOTP verification result")
        body_text = self.browser.find_element(By.TAG_NAME, "body").text
        if "Invalid Code" in body_text:
            raise Exception("No-IP rejected the TOTP code")
        if "Too Many" in body_text:
            raise Exception("No-IP rate-limited TOTP verification")
        logger.info("Two-factor authentication succeeded")

    def login(self):
        logger.info(f"Opening {LOGIN_URL} ...")
        self.browser.get(LOGIN_URL)
        if logger.level == logging.DEBUG:
            self.browser.save_screenshot(f"{SCREENSHOTS_PATH}/debug1.png")

        logger.info("Logging in...")
        self._fill_credentials()
        self._solve_captcha()
        self._fill_otp()

        if logger.level == logging.DEBUG:
            time.sleep(1)
            self.browser.save_screenshot(f"{SCREENSHOTS_PATH}/debug2.png")

    def open_hosts_page(self):
        logger.info(f"Opening {HOST_URL} ...")
        try:
            self.browser.get(HOST_URL)
        except TimeoutException as e:
            logger.error(f"The process has timed out: {e}")
            self.browser.save_screenshot(f"{SCREENSHOTS_PATH}/timeout.png")

    def update_hosts(self):
        self.open_hosts_page()
        time.sleep(3)

        records = parse_dns_records(self.browser.page_source)
        if records:
            self.update_dns_records(records)
            return

        hosts = self.get_hosts()
        for host in hosts:
            host_name = self.get_host_link(host).text
            expiration_days = self.get_host_expiration_days(host)
            logger.info(f"expiration days: {expiration_days}")
            if expiration_days < 7:
                logger.info(
                    f"Host {host_name} is about to expire, confirming host..")
                host_button = self.get_host_button(host)
                self.update_host(host_button, host_name)
                logger.info(f"Host confirmed: {host_name}")
                self.browser.save_screenshot(
                    f"{SCREENSHOTS_PATH}/{host_name}-results.png"
                )
            else:
                logger.info(
                    f"Host {host_name} is yet not due, remaining days to expire: {expiration_days}"
                )

    def update_dns_records(self, records):
        for record in records:
            host_id = record["host_id"]
            hostname = record["hostname"]
            if record["need_confirm"]:
                logger.info(
                    f"Host {hostname} needs confirmation; confirming host...")
                self.touch_dns_record(host_id, hostname)
                logger.info(f"Host confirmed: {hostname}")
            else:
                logger.info(
                    f"Host {hostname} is active; confirmation is not due")

    def touch_dns_record(self, host_id, hostname):
        result = self.browser.execute_async_script(
            """
            const hostId = arguments[0];
            const done = arguments[arguments.length - 1];
            (async () => {
                const endpoint = `/ajax/host/${hostId}/touch`;
                const headers = {
                    "Accept": "text/html;hx=1",
                    "HX-Current-URL": window.location.href,
                    "HX-Request": "true",
                    "X-Requested-With": "XMLHttpRequest"
                };
                const meta = document.querySelector(
                    'meta[name="csrf-token"]');
                if (meta && meta.content) {
                    headers["X-CSRF-TOKEN"] = meta.content;
                } else {
                    const cookie = document.cookie.split("; ")
                        .find(value => value.startsWith("XSRF-TOKEN="));
                    if (cookie) {
                        headers["X-XSRF-TOKEN"] = decodeURIComponent(
                            cookie.slice("XSRF-TOKEN=".length));
                    }
                }
                const response = await fetch(endpoint, {
                    method: "GET",
                    credentials: "same-origin",
                    headers
                });
                done({ok: response.ok, status: response.status});
            })().catch(error => done({
                ok: false,
                status: 0,
                error: String(error)
            }));
            """,
            host_id,
        )
        if not result or not result.get("ok"):
            error = result.get("error") if result else None
            status = result.get("status") if result else None
            raise Exception(
                f"Failed to confirm host {hostname} "
                f"(host ID {host_id}, status {status}: {error})")

        # Reload after the HTMX request and require the server-rendered page
        # to remove the confirmation action before reporting success.
        self.browser.get(HOST_URL)
        time.sleep(3)
        updated_records = parse_dns_records(self.browser.page_source)
        updated = next(
            (record for record in updated_records
             if record["host_id"] == host_id),
            None,
        )
        if updated is None or updated["need_confirm"]:
            raise Exception(
                f"No-IP did not confirm host {hostname} "
                f"(host ID {host_id})")
        self.browser.save_screenshot(
            f"{SCREENSHOTS_PATH}/{hostname}-results.png")

    def update_host(self, host_button, host_name):
        logger.info(f"Updating {host_name}")
        host_button.click()
        time.sleep(1)
        try:
            upgrade_element = self.browser.find_element(
                By.XPATH, "//h2[@class='big']")
            intervention = upgrade_element.text == "Upgrade Now"
        except NoSuchElementException:
            intervention = False
        except Exception as e:
            logger.error(f"An unexpected error occurred: {e}")
            intervention = False  # Assume no intervention needed on unexpected errors

        if intervention:
            raise Exception(
                f"Manual intervention required for host {host_name}. Upgrade text detected."
            )
        self.browser.save_screenshot(
            f"{SCREENSHOTS_PATH}/{host_name}_success.png")

    def get_host_expiration_days(self, host):
        try:
            host_remaining_days = host.find_element(
                By.XPATH,
                ".//a[contains(@class, 'no-link-style') and contains(@class, 'popover-info')]",
            ).get_attribute("data-original-title")
        except NoSuchElementException:
            logger.warning(
                "Could not find expiration days element. Assuming host is expired or element has changed.")
            return 0
        regex_match = re.search(r"\d+", host_remaining_days)
        if regex_match is None:
            raise Exception(
                "Expiration days label does not match the expected pattern"
            )
        expiration_days = int(regex_match.group(0))
        return expiration_days

    def get_host_link(self, host):
        return host.find_element(By.XPATH, ".//a[contains(@class, 'link-info') and contains(@class, 'cursor-pointer')]")

    def get_host_button(self, host):
        return host.find_element(
            By.XPATH, ".//following-sibling::td[contains(@class, 'text-right-md')]/button[contains(@class, 'btn-success')]"
        )

    def get_hosts(self) -> list:
        host_tds = self.browser.find_elements(
            By.XPATH, '//td[@data-title="Host"]')
        if len(host_tds) == 0:
            with open(f"{SCREENSHOTS_PATH}/page.html", "w") as f:
                f.write(self.browser.page_source)
            raise Exception("No hosts or host table rows not found")
        return host_tds

    def run(self) -> int:
        return_code = 0
        try:
            self.login()
            self.update_hosts()
        except Exception as e:
            logger.error(f"An error has ocurred while Robot was running: {e}")
            self.browser.save_screenshot(f"{SCREENSHOTS_PATH}/exception.png")
            return_code = 1
        finally:
            self.browser.quit()
        return return_code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        prog="noip DDNS auto renewer",
        description="Renews each of the no-ip DDNS hosts that are below 7 days to expire period",
    )
    parser.add_argument("-u", "--username", required=True)
    parser.add_argument("-p", "--password", required=True)
    parser.add_argument("-s", "--totp-secret", required=True)
    parser.add_argument("-t", "--https-proxy", required=False)
    parser.add_argument("-d", "--debug", type=bool,
                        default=False, required=False)
    args = vars(parser.parse_args())

    # Set debug level
    logger.setLevel(logging.DEBUG if args["debug"] else logging.INFO)

    return_code = NoIPUpdater(
        args["username"],
        args["password"],
        args["totp_secret"],
        args["https_proxy"],
    ).run()
    sys.exit(return_code)
