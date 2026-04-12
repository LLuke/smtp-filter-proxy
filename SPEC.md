To ensure absolute auditability, we will split the logging into two distinct files:

1.  **`received.jsonl`**: A "pre-processing" log that records every connection attempt and the raw metadata the moment the `DATA` command is received.
2.  **`processed.jsonl`**: A "post-processing" log that records the final outcome (storage ID, whitelist status, and delivery result).

### 1. Configuration (`config.toml`)

```toml
[server]
listen_address = "127.0.0.1"
listen_port = 2025
maildir_path = "./my_maildir"
# Log 1: Every hit on the server
log_received = "received.jsonl"
# Log 2: The final result of processing
log_processed = "processed.jsonl"
delivery_enabled = true 

[filters]
sender_whitelist = ["me@example.com"]
recipient_whitelist = ["client1@gmail.com"]

[downstream]
host = "smtp.your-provider.com"
port = 465
username = "your_username"
password = "your_password"
```

---

### 2. Full Python Script

```python
import asyncio
import mailbox
import os
import json
import tomllib
from datetime import datetime
from email import message_from_bytes
from aiosmtpd.controller import Controller
from aiosmtplib import send

def load_config():
    with open("config.toml", "rb") as f:
        return tomllib.load(f)

class FilteringHandler:
    def __init__(self, config):
        self.config = config
        self.s_whitelist = set(config['filters']['sender_whitelist'])
        self.r_whitelist = set(config['filters']['recipient_whitelist'])
        self.maildir_path = config['server']['maildir_path']
        self.log_rx = config['server'].get('log_received', 'received.jsonl')
        self.log_px = config['server'].get('log_processed', 'processed.jsonl')
        self.delivery_enabled = config['server'].get('delivery_enabled', True)
        self.ds = config['downstream']

    def quick_log(self, filepath, entry):
        """Helper to append JSON entries to specific log files."""
        with open(filepath, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    async def handle_DATA(self, server, session, envelope):
        # --- PHASE 1: IMMEDIATE RECEIPT LOGGING ---
        start_time = datetime.now()
        sender = envelope.mail_from
        recipients = envelope.rcpt_tos
        raw_content = envelope.content
        
        # Log immediately upon arrival
        rx_entry = {
            "timestamp": start_time.isoformat(),
            "event": "RECEIVE",
            "peer": session.peer[0] if session.peer else "unknown",
            "envelope_from": sender,
            "envelope_to": recipients,
            "size_bytes": len(raw_content)
        }
        self.quick_log(self.log_rx, rx_entry)

        # --- PHASE 2: STORAGE ---
        mail_id = "FAILED"
        try:
            if not os.path.exists(self.maildir_path):
                mailbox.Maildir(self.maildir_path, create=True)
            mdir = mailbox.Maildir(self.maildir_path)
            mail_id = mdir.add(raw_content)
        except Exception as e:
            print(f"Storage Error: {e}")
            return '451 Local storage failure'

        # --- PHASE 3: PROCESSING & FILTERING ---
        outcome = {"status": "PENDING", "maildir_id": mail_id}
        
        # Check Whitelist
        if sender not in self.s_whitelist:
            outcome.update({"status": "REJECTED", "reason": "Sender not whitelisted"})
        else:
            unauthorized = [r for r in recipients if r not in self.r_whitelist]
            if unauthorized:
                outcome.update({"status": "REJECTED", "reason": f"Unauthorized recipients: {unauthorized}"})
            else:
                # --- PHASE 4: DELIVERY ---
                if not self.delivery_enabled:
                    outcome["status"] = "SIMULATED_OK"
                else:
                    try:
                        await send(
                            raw_content,
                            sender=sender,
                            recipients=recipients,
                            hostname=self.ds['host'],
                            port=self.ds['port'],
                            username=self.ds['username'],
                            password=self.ds['password'],
                            use_tls=True,
                            timeout=30
                        )
                        outcome["status"] = "DELIVERED"
                    except Exception as e:
                        outcome.update({"status": "RELAY_FAILED", "error": str(e)})

        # --- PHASE 5: FINAL PROCESSING LOG ---
        px_entry = {
            "timestamp": datetime.now().isoformat(),
            "event": "PROCESS_RESULT",
            "maildir_id": mail_id,
            "from": sender,
            "status": outcome["status"],
            "reason": outcome.get("reason"),
            "error": outcome.get("error"),
            "duration_ms": (datetime.now() - start_time).total_seconds() * 1000
        }
        self.quick_log(self.log_px, px_entry)

        # Return SMTP Response
        if outcome["status"] in ["DELIVERED", "SIMULATED_OK"]:
            return '250 OK'
        elif outcome["status"] == "REJECTED":
            return f'550 {outcome["reason"]}'
        else:
            return '554 Downstream relay failed'

async def main():
    config = load_config()
    server_cfg = config['server']
    controller = Controller(FilteringHandler(config), 
                            hostname=server_cfg['listen_address'], 
                            port=server_cfg['listen_port'])
    controller.start()
    print(f"Dual-Log SMTP Service active on {server_cfg['listen_port']}")
    try:
        while True: await asyncio.sleep(1)
    except KeyboardInterrupt:
        controller.stop()

if __name__ == "__main__":
    asyncio.run(main())
```

### Code Review Analysis:
* **Separation of Concerns:** The `quick_log` method makes it easy to write to different destinations without cluttering the main logic.
* **Performance Tracking:** I added `duration_ms` to the `processed.jsonl` log. This helps you monitor if your downstream SMTP server or disk I/O is slowing down.
* **Data Integrity:** By logging the `maildir_id` in the second log, you create a relational link between the raw file on disk and the result of the filtering logic.
* **Reliability:** If the script fails between Log 1 and Log 2, you will see an entry in `received.jsonl` without a matching entry in `processed.jsonl`, which is a perfect indicator of a crash or unexpected exit during processing.
