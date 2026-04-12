To provide a high-quality code review of your test infrastructure, the following suite is organized to verify the three pillars of your service: Whitelisting, BCC/Envelope Integrity, and Audit Logging.

The `run_test` function uses keyword-only arguments (`*`) to prevent parameter swapping—a common source of "false positive" test results in security scripts.

### 1. The Test Runner (run_tests.py)

```python
import smtplib
from email.message import EmailMessage

def run_test(*, name, sender, to_header, envelope_list, expect_success=True):
    """
    Standardized test runner for SMTP Proxy validation.
    
    :param name: Descriptive name for the test case
    :param sender: The 'MAIL FROM' address
    :param to_header: The 'To:' string inside the email headers
    :param envelope_list: The actual recipients (RCPT TO commands)
    :param expect_success: Whether we expect a 250 OK (True) or 550 Error (False)
    """
    print(f"EXECUTING: {name}")
    
    msg = EmailMessage()
    msg['Subject'] = f"Test: {name}"
    msg['From'] = sender
    msg['To'] = to_header
    msg.set_content(f"Validation data for {name}\nSender: {sender}\nEnvelope: {envelope_list}")

    try:
        # Connect to the local Python proxy
        with smtplib.SMTP('127.0.0.1', 2025, timeout=5) as server:
            # We explicitly separate the message (headers) from the envelope
            server.send_message(msg, from_addr=sender, to_addrs=envelope_list)
            
            if expect_success:
                print("  PASS: Accepted as expected.")
            else:
                print("  FAIL: Message was accepted but should have been REJECTED.")
                
    except smtplib.SMTPResponseException as e:
        if not expect_success:
            print(f"  PASS: Rejected as expected ({e.smtp_code}: {e.smtp_error.decode()})")
        else:
            print(f"  FAIL: Unexpected rejection ({e.smtp_code}: {e.smtp_error.decode()})")
    except Exception as e:
        print(f"  ERROR: Connection failed: {e}")
    print("-" * 50)

# =================================================================
# TEST CASES FOR CODE REVIEW
# =================================================================

if __name__ == "__main__":
    
    # CASE 1: Baseline Success
    # Tests standard flow: whitelisted sender and whitelisted recipient.
    run_test(
        name="Baseline Success",
        sender="me@example.com",
        to_header="client1@gmail.com",
        envelope_list=["client1@gmail.com"],
        expect_success=True
    )

    # CASE 2: Sender Whitelist Violation
    # Tests that an unauthorized sender is blocked even if sending to a valid recipient.
    run_test(
        name="Unauthorized Sender",
        sender="stranger@internet.com",
        to_header="client1@gmail.com",
        envelope_list=["client1@gmail.com"],
        expect_success=False
    )

    # CASE 3: Recipient Whitelist Violation
    # Tests that a whitelisted sender cannot send to an unauthorized recipient.
    run_test(
        name="Unauthorized Recipient",
        sender="me@example.com",
        to_header="blocked-user@competitor.com",
        envelope_list=["blocked-user@competitor.com"],
        expect_success=False
    )

    # CASE 4: Valid BCC (Envelope/Header Mismatch)
    # Tests that 'manager@work.com' receives the mail even though they aren't in the headers.
    run_test(
        name="Valid Hidden BCC",
        sender="me@example.com",
        to_header="client1@gmail.com",
        envelope_list=["client1@gmail.com", "manager@work.com"],
        expect_success=True
    )

    # CASE 5: Unauthorized BCC (Security Unmasking)
    # Tests that sneaking an unauthorized user into the envelope triggers a 550 rejection,
    # even if the 'To:' header looks perfectly valid.
    run_test(
        name="Unauthorized Hidden BCC",
        sender="me@example.com",
        to_header="client1@gmail.com",
        envelope_list=["client1@gmail.com", "hacker@outside.com"],
        expect_success=False
    )

    # CASE 6: Multiple CC Recipients
    # Tests handling of multiple whitelisted recipients in a single transaction.
    run_test(
        name="Multi-Recipient CC",
        sender="me@example.com",
        to_header="client1@gmail.com, manager@work.com",
        envelope_list=["client1@gmail.com", "manager@work.com"],
        expect_success=True
    )
```

---

### Understanding the CC vs. BCC Testing Logic

When reviewing these test cases, it is helpful to visualize how the SMTP protocol separates the "Envelope" from the "Data" (Headers). 



* **CC Testing (Case 6):** We pass the CC'd addresses in both the `to_header` (for the email client to display) and the `envelope_list` (for the server to deliver). The proxy validates every address in that list.
* **BCC Testing (Case 4 & 5):** We omit the address from the `to_header` but include it in the `envelope_list`. 
    * In **Case 4**, the proxy sees `manager@work.com` in the envelope, matches it against the TOML whitelist, and allows it. 
    * In **Case 5**, it sees `hacker@outside.com` in the envelope. Because this address is not in the whitelist, the proxy rejects the entire session—protecting you from "shadow" copies being sent to unauthorized parties.

### Post-Test Verification Checklist
After running these tests, you should verify the following files to ensure the "Save-First" requirement is met:
1.  **Maildir Check:** Do you have 6 files in `./my_maildir/new/`? (There should be one for every attempt, even the rejections).
2.  **Log Check (Received):** Does `received.jsonl` show 6 entries?
3.  **Log Check (Processed):** Does `processed.jsonl` show 6 entries with the correct `status` fields (DELIVERED, REJECTED, etc.)?
