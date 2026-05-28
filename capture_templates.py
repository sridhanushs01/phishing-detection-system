# capture_templates.py
import os, time
import undetected_chromedriver as uc
from selenium.webdriver.chrome.options import Options

TEMPLATES = {
    "google": "https://accounts.google.com/signin/v2/identifier",
    "facebook": "https://www.facebook.com/login",
    "instagram": "https://www.instagram.com/accounts/login/",
    "github": "https://github.com/login"
}

def capture_all(out_dir="templates"):
    os.makedirs(out_dir, exist_ok=True)
    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--window-size=1400,900")
    driver = uc.Chrome(options=opts)
    try:
        for name, url in TEMPLATES.items():
            print("Capturing", name, url)
            try:
                driver.get(url)
                time.sleep(3.5)
                path = os.path.join(out_dir, f"{name}.png")
                png = driver.get_screenshot_as_png()
                with open(path, "wb") as f:
                    f.write(png)
                print("Saved:", path)
            except Exception as e:
                print("Failed to capture", name, e)
    finally:
        driver.quit()

if __name__ == "__main__":
    capture_all()
