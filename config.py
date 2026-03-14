import os
from dotenv import load_dotenv

load_dotenv()

SLACK_WEBHOOK_URL  = os.getenv("SLACK_WEBHOOK_URL", "")
SECRET_KEY         = os.getenv("SECRET_KEY", "dev-only-change-in-production")
LOG_DIR            = os.getenv("LOG_DIR", "logs")
SCANNER_THRESHOLD  = int(os.getenv("SCANNER_THRESHOLD", "10"))
SCANNER_WINDOW     = int(os.getenv("SCANNER_WINDOW", "60"))
ALERT_COOLDOWN     = int(os.getenv("ALERT_COOLDOWN", "300"))
