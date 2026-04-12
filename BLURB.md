## Background

### The Infrastructure Choice
Our production environment relies on hosted and hardened IMAP/SMTP infrastructure. We intentionally avoid using "retail" solutions like those from the major webmail providers. Their services are prone to unplanned and disruptive changes that follow the "wind of the day" and their targeted-ad interests rather than adhering to the continuous industrial standards improvement required for stable, unattended runs. Those frequent policy changes can easily break production workflows.

### Our Security Layer: The Email Proxy
Due to well-known email vulnerabilities within OpenClaw, we have implemented a mandatory protection layer using proxy servers:

* **For Inbound (IMAP):** While we also offer a well-designed and implemented commercial solution, users may find existing community projects like `esukram/imap-proxy` usable to ensure OpenClaw has read-only access. This prevents accidental data deletion or unauthorized server modifications. (Note: We do not recommend or endorse any third-party solutions without rigorous security review, integration, and testing).
* **For Outbound (SMTP):** After finding that existing solutions failed to meet our production requirements, we developed **`smtp-filter-proxy`** for the community.
    * This is a minimal, focused server that restricts OpenClaw to sending mail only to whitelisted domains, creating a permanent audit trail.
    * We have released the core version to the community under **AGPLv3**.

For businesses that prefer a supported solution, we offer **commercial licenses** or accept GitHub Sponsors that include our full proprietary suite, security audit reports, setup assistance, enterprise-grade support, and custom feature development, including a more user-friendly interface.

### The "Prompt Injection" Problem
We didn't integrate email into OpenClaw lightly. As Peter Steinberger noted, the problem of prompt injection remains "unsolved[1]." Unlike a private Discord or Telegram bot, email is an open door for spam, phishing, and forgery. This is part of the reason why OpenClaw supports email only via community-provided skills instead of a built-in channel service.

To neutralize this, we quarantine all inbound mail from external addresses or suspected forgeries—a feature missing from the community projects we surveyed. This ensures the OpenClaw environment remains completely shielded. Interestingly, what works for an AI also works for human beings—particularly those in a "state of frailty" who are frequently targeted by email-based threats. For an AI like OpenClaw, these threats are more severe; thus we need a stronger suit of armor.

---

### [1] Peter Steinberger interview
[Transcript for OpenClaw: The Viral AI Agent that Broke the Internet](https://lexfridman.com/peter-steinberger-transcript)  – Peter Steinberger | Lex Fridman Podcast #491

### [2] SMTP Projects Evaluated
Like IMAP, we did exhaustive research on currently available solutions. While some are useful for local development, they are not designed for the specific filtering, auditing, and hardening needs of a secured OpenClaw environment for internal work.

---

### User Perspective: Why Safety Comes First
> "We adopted this solution only after the foundation—reproducible setup, rollbacks, monitoring, and backups—was implemented under their guidance. It’s about avoiding the nasty business interruptions we’ve seen elsewhere. With the email and web security they provided properly taken care of, we finally sleep soundly at night."
