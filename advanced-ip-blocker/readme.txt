=== Advanced IP Blocker ===
Contributors: inilerm
Author URI: https://advaipbl.com/
Donate link: https://donate.stripe.com/14AdRa04bgGk7V35zRgUM01
Tags: security, firewall, waf, geoblocking, 2fa
Requires at least: 5.9
Tested up to: 7.1
Tested up to ClassicPress: 2.x
Stable tag: 8.13.29
Requires PHP: 8.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A complete WordPress security firewall: blocks IPs, bots, countries & ASN. Includes an intelligent WAF, Threat Scoring, Geo-Challenge, and 2FA.

== Description ==

**Advanced IP Blocker** is your all-in-one security solution to safeguard your WordPress website from a wide range of threats. This plugin provides a comprehensive suite of tools to automatically detect and block malicious activity, including brute-force attacks, vulnerability scanning, and spam bots. With its intuitive interface, you can easily manage whitelists, blocklists, and view detailed security logs to understand exactly how your site is being protected.

> **Important Note on PHP Version:**
> To ensure maximum security and access to all features, we strongly recommend using **PHP 8.1 or higher**. Some advanced features (like the local MaxMind database or full 2FA management via WP-CLI) require PHP 8.1.

**Key Features:**
*   **Critical Admin & Privilege Escalation Alerts:** Receive immediate Email and/or Push notifications (with an optional dedicated agency security email) whenever a new Administrator is created, a user is promoted to Administrator, public registration or default admin role settings are modified, or an Administrator logs in from a new country.
*   **Push Notifications (Slack, Discord, Teams & Native Telegram Bot API):** Get real-time security alerts delivered to your team channels, including native Telegram Bot API support with HTML formatting and forum topic (`message_thread_id`) routing.
*   **Advanced Rules Engine with Dry-Run (`Log Only`) Mode:** Create powerful, custom security rules with multiple conditions (IP, Country, ASN, URI, User-Agent, Request Method, Referer, Username) and actions (Block, Challenge, Rate Limit, Threat Score, or `Log Only` simulation to safely test rules in production without blocking legitimate traffic).
*   **Firewall & Proxy Diagnostics + Anonymized Support Report:** Run instant local checks for Proxy/Whitelist misconfigurations, active security/WAF plugin conflicts, and internal DB/FIM/OPcache health, and copy a 100% anonymized technical report in one click.
*   **File Integrity Monitor & Malware Scanner:** Automatically scans WordPress core files, active plugins/themes, and the `uploads` directory for malware, hidden PHP shells, and unauthorized modifications. Safely neutralize threats in an encrypted Quarantine Vault, with built-in graceful degradation if server antivirus software quarantines the scanner engine.
*   **Admin Access Control:** Granular control over which administrators can access the plugin's configuration dashboard. Restrict plugin management while keeping firewall rules intact for all editors and admins.
*   **Hardening & Core Protection:** Powerful tools to disable WordPress application passwords, turn off the built-in file editor, block PHP execution in the uploads folder, protect REST API user endpoints from enumeration, and hide the WordPress version from attackers.
*   **Intelligent Zero-Day WAF Sync:** Automatically download and apply critical WAF signatures from the AIB Central Server. Stay protected against zero-day vulnerabilities without needing to update the plugin manually, running completely independent of your custom WAF configuration.
*   **Block Ghost IPs:** Automatically block IPs without ASN and Reverse DNS to stop anonymous traffic (Warning: Could cause false positives if rDNS is misconfigured by ISPs).
*   **Captcha Integrations (Turnstile & hCaptcha):** Seamlessly integrate modern verification challenges like Cloudflare Turnstile and hCaptcha, with granular control per module and a smart fallback to our invisible JS Challenge to prevent accidental lockouts.
*   **Rate Limiting Advanced Rules:** Create highly specific rate limits for different endpoints. Set a strict limit with a Turnstile challenge for `/login`, while keeping a more generous limit with a temporary block for your main API, all without affecting the rest of the site.
*   **Distributed Attack Protection (Auto-Panic):** Automatically shields your entire site with a global JS challenge during massive traffic spikes, keeping your server online while intelligently bypassing trusted bots and excluded routes.
*   **IP & ASN Diagnostics Tool:** A complete Inspector tool integrated directly into the admin bar. Quickly audit any IP or ASN against your Geolocation database, Threat Scoring system, Spamhaus drops, and manual blocking rules in real-time.
*   **Advanced Rules Import/Export:** Seamlessly migrate or backup your custom security rules across multiple WordPress websites with full JSON validation, structural deduplication, and client-side file generation.
*   **Granular JS Challenge Modes:** Choose between "Managed" (human interaction checkbox) and "Automatic" (invisible Proof-of-Work execution) per security module.
*   **Country Selector Copy/Paste:** Instantly copy and paste a raw list of 2-letter country codes directly into Geoblocking, Geo-Challenge, and Whitelist Login fields.
*   **AIB Cloud Network V3:** Next-generation distributed threat intelligence network with individual API Keys per site, fast indexed database lookups (`wp_advaipbl_community_ips`), and optimized background synchronization.
*   **Whitelist Login Countries (with Threat Scoring Integration):** Restrict your WordPress login page and XML-RPC to only allow connections from specific, whitelisted countries, accumulating Threat Score points for persistent bots while keeping access open for legitimate travelers.
*   **Bulk Import/Export & Bulk Actions:** Import massive lists of IPs via CSV or manual entry with strict duration inheritance and conflict resolution, plus full bulk-action management for Whitelist and Blocked IPs.
*   **Internal Security & Forensics (Activity Audit Log):** Track every sensitive WordPress event (plugin installs, settings changes, role changes, user logins) with timestamped, immutable records.
*   **Deep Scan & Vulnerability Scanner:** Audit your WordPress environment instantly against a database of 30,000+ known vulnerabilities, with optional scheduled email security summaries.
*   **Server IP Reputation Check:** Instantly audit your web server's IP address against major blacklists (Spamhaus, AbuseIPDB) to diagnose SEO and email delivery issues.
*   **HTTP Security Headers:** Easily configure HSTS, X-Frame-Options, X-Content-Type-Options, CSP (including Report-Only mode), and Permissions-Policy.
*   **Cloud Edge Defense (Cloudflare):** Connect your site directly to Cloudflare's global network and automatically sync your blocklists to stop attackers at the edge with zero server load.
*   **Server-Level Firewall (.htaccess) & File Hardening:** Write blocking rules and protect sensitive files (`wp-config.php`, `readme.html`, `.git`) directly at the Apache/LiteSpeed level before PHP or WordPress loads.
*   **Auto-Cleaning Logic:** Smart expiration handling automatically removes stale IPs from both the local database and external firewalls (Cloudflare / `.htaccess`).
*   **AbuseIPDB Integration:** Proactively check unknown visitor IPs against AbuseIPDB's real-time crowdsourced database and block high-risk actors on their very first request.
*   **Edge Firewall Mode:** Protect any standalone PHP file or non-WordPress folder on your server using `auto_prepend_file`.
*   **Smart & Known Bot Verification:** Uses reverse DNS lookups to verify legitimate crawlers (Googlebot, Bingbot), supports official uptime monitoring bot IP lists (UptimeRobot, Pingdom), and recognizes legitimate iOS iCloud Private Relay and social preview traffic.
*   **Advanced IP Spoofing Protection (Trusted Proxies):** Zero-trust Trusted Proxies system with one-click Quick Add presets for Cloudflare, Fastly, and QUIC.cloud CIDRs so the plugin always resolves the true visitor IP.
*   **Geo-Challenge & Endpoint Lockdown Mode:** Present a quick JavaScript challenge to high-risk countries or automatically shield `wp-login.php` and `xmlrpc.php` during sustained distributed attacks.
*   **Two-Factor Authentication (2FA) & Active User Session Management:** Secure accounts with TOTP authentication, backup codes, role enforcement, and per-device session monitoring/termination.
*   **IP Trust & Threat Scoring System:** Assigns contextual "threat points" to suspicious IPs and blocks them only when they reach your configured threshold.
*   **Attack Signature Engine:** Proactively stops distributed botnets by identifying and challenging the attacker's fingerprint rather than just individual IPs.
*   **Web Application Firewall (WAF):** Block SQLi, XSS, path traversal, and RCE attempts with customizable rulesets and exclusions.
*   **And much more:** Onboarding Setup Wizard, Rate Limiting, Country & ASN Blocking (with Spamhaus support), ASN Whitelisting, Google reCAPTCHA, Honeypots, White-Label filter (`advaipbl_show_branding`), and Full WP-CLI Support.


== Installation ==

1.  Upload the `advanced-ip-blocker` folder to the `/wp-content/plugins/` directory.
2.  Activate the plugin through the 'Plugins' menu in WordPress.
3.  A new **"Security"** menu item will appear in your admin sidebar. All settings are located there.
4.  **Crucial:** Visit `Security > Dashboard > System Status` to ensure your IP and your server's IP are whitelisted. Use the one-click buttons if they are not.

== Frequently Asked Questions ==

= How do Push Notifications (Slack, Discord, Microsoft Teams & Telegram) work? =
You can receive real-time security alerts in your team chat channels under `Security > Settings > Notifications`. Paste one webhook URL per line for Slack, Discord, Microsoft Teams, or native Telegram Bot API (`https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>`, with optional `&message_thread_id=<TOPIC_ID>` for forum groups). For step-by-step setup instructions, see our [Push Notifications & Webhooks Guide](https://advaipbl.com/push-notifications-webhooks-slack-discord-telegram/).

= What are Critical Admin & Privilege Escalation Alerts? =
Located under `Security > Settings > Internal Security & Forensics`, this feature sends immediate alerts (via Email, Push Webhooks, or Both, with an optional dedicated agency security email) whenever a high-risk administrative change occurs: a new Administrator account is created, an existing user is promoted to Administrator, public registration (`users_can_register`) is enabled, the default role is changed to Administrator, or an Administrator logs in from a new country.

= What is the "Log Only (Simulate / Dry-Run)" mode in Advanced Rules? =
When building a complex custom rule in the Advanced Rules Engine, you can select `Log Only (Simulate / Dry-Run)` as the action. The plugin will evaluate the rule against live traffic, increment hit counters, and record simulated matches in Security Logs without blocking or challenging visitors—allowing you to validate accuracy before switching the rule to Block or Challenge.

= What is the Firewall & Proxy Diagnostics tool and Anonymized Support Report? =
Inside `Security > Site Scanner`, the Local Scan includes a dedicated Firewall & Proxy Diagnostics card that checks for reverse-proxy/whitelist misconfigurations, conflicts with other active security/WAF plugins, and internal database/FIM/OPcache health. You can also click **Copy Anonymized Support Report** to copy a clean technical snapshot (with domains, IPs, emails, and API tokens automatically excluded) for troubleshooting or support tickets.

= How does Admin Access Control work? =
By default, all users with the Administrator role can access and configure Advanced IP Blocker. If you have multiple administrators but only want specific users to manage security settings, you can explicitly select them in the "Hardening & Core Protection" tab. The primary admin (ID 1) is always protected from lockouts. Other admins will not even see the "Security" menu.

= Can I block PHP execution in the Uploads folder? =
Yes! In the "Hardening & Core Protection" section, you can enable "Block PHP in Uploads". The plugin will automatically place a specialized .htaccess file in your uploads directory to prevent any uploaded scripts from being executed, which is a common backdoor technique used by attackers.

= What is the Intelligent Zero-Day WAF Sync? =
This is a game-changing feature that automatically synchronizes your site's Web Application Firewall with our Central Security Server. Once a day, the plugin securely downloads the latest zero-day vulnerability signatures (e.g., for critical CVEs or widespread exploits) and injects them directly into the scanning engine. This means your site is protected instantly against new threats without waiting for a plugin update. Importantly, these rules run in a dedicated, invisible layer and will NEVER overwrite or interfere with your own custom WAF rules.

= What is Block Ghost IPs? =
This feature automatically blocks incoming traffic from IP addresses that lack an Autonomous System Number (ASN) and Reverse DNS (rDNS) record. Since legitimate traffic almost always has these identifiers, Ghost IPs are often malicious actors trying to hide. Please note that this can cause false positives if a legitimate Internet Service Provider (ISP) has misconfigured their rDNS.

= What are Captcha Integrations (Turnstile & hCaptcha)? =
Our new Captcha Integrations allow you to seamlessly connect modern verification challenges like Cloudflare Turnstile and hCaptcha to your security modules. You can set a Global Default Engine and even apply different challenges granularly per module. To ensure your site never breaks, it includes a smart fallback to our invisible JS Challenge if your API keys are ever misconfigured or missing.

= How do Rate Limiting Advanced Rules work? =
Instead of a single global rate limit for your entire site, Advanced Rules allow you to define custom limits for specific URLs or endpoints. You can define the maximum number of requests, the time window, and the specific action (like returning a 429 error, a 403 block, or triggering a Turnstile/hCaptcha challenge) for each endpoint independently. This is ideal for protecting sensitive areas like login pages or APIs with stricter limits while allowing normal traffic on the rest of the site.

= What is Distributed Attack Protection (Auto-Panic)? =
This feature automatically engages a global JavaScript challenge to protect your server resources from massive spikes in malicious traffic. It monitors the number of blocks within a specific time window and, if the threshold is reached, it shields the entire site. Legitimate administrators, verified bots (like Googlebot), and explicitly excluded URLs are bypassed. You can configure the thresholds and notification preferences under Security > Settings > Core Protections.

= What is the IP & ASN Diagnostics Tool (IP Inspector)? =
It is a powerful built-in utility located in your Security menu (and top admin bar) that allows you to manually inspect any IP address or Autonomous System Number (ASN). It instantly cross-references the subject against your Geolocation databases, Threat Scoring system, AbuseIPDB, Spamhaus drops, and local whitelists/blocklists. It is the ultimate tool for investigating suspicious traffic or verifying if a legitimate user was blocked by a specific rule.

= How does the Vulnerability Scanner work? =
The scanner checks your site in two ways:
Local Scan: Checks for outdated PHP versions, WordPress core updates, debug mode risks, and SSL status. This runs locally and instantly.
Deep Scan (Vulnerability Audit): Checks your installed plugins and themes against our central database of known security vulnerabilities (CVEs). This process is manual (you click a button) to ensure it never slows down your site during normal operation.

= What is the new Audit Log? =
The Audit Log is your site's "black box". It records critical administrative actions such as plugin activations, settings changes, and file modifications. This helps you identify "who did what and when," which is essential for troubleshooting and security forensics.

= How does the File Integrity Monitor (FIM) work? =
The FIM acts as a forensic security layer. It takes cryptographic fingerprints of your most critical core files (like `wp-config.php`) and monitors plugins/themes to detect unauthorized modifications. Additionally, it recursively scans your `wp-content/uploads/` media folder to detect hidden PHP web shells and malware signatures, allowing you to neutralize threats in an encrypted Quarantine Vault. For full details, see our [File Integrity Monitor & Malware Scanner Guide](https://advaipbl.com/file-integrity-monitor-malware-scanner/).

= Why did you move the Community Blocklist to a custom table? =
To ensure maximum performance as the network grows. Storing thousands of IPs in standard WordPress options (wp_options) can slow down a site. By moving this data to a dedicated, indexed database table (wp_advaipbl_community_ips), we ensure that lookups are lightning-fast (O(1) complexity) and consume negligible memory, regardless of how many threats we track.

= What is the Community Defense Network? =
It is a collaborative security feature where users share anonymized data about verified attacks (like SQL injections caught by the WAF or IPs flagged by AbuseIPDB). Our central server aggregates this data to create a global blocklist of active threats. You can choose to contribute data ("Join") and/or use the global list to protect your site ("Enable Blocking").

= Does the Community Network slow down my site? =
No. Queued attack reports are sent in the background via WP-Cron (hourly, only when there are pending reports) and the global blocklist is synchronized every 6 hours into a local indexed database table, so checking an IP against it is instant (microseconds) with zero external API calls during visitor requests.

= How do I set up Cloud Edge Defense (Cloudflare)? =
You need a free Cloudflare account and your domain must be using Cloudflare's nameservers.
1. Go to Security > Settings > Cloud Edge Defense.
2. Enter your Cloudflare API Token (with "Zone > Firewall Services > Edit" permissions) and Zone ID.
3. Click "Verify" and save.
The plugin will now automatically push your blocked IPs to Cloudflare's Firewall. For a step-by-step guide with screenshots, click the help icon in the settings or visit our website.

= Is the Server-Level Firewall (.htaccess) safe? =
Yes. Safety is our priority.
1. Backups: The plugin automatically creates a timestamped backup of your .htaccess file in a protected folder every time it writes new rules.
2. Compatibility: It automatically detects your server type and generates valid syntax for Apache 2.2 or 2.4.
3. Safety Limit: It includes a safety limit on the number of IPs written to the file to prevent server memory issues.

= What if I use Nginx instead of Apache? =
The "Server-Level Firewall (.htaccess)" feature relies on Apache/LiteSpeed specific files. If you use Nginx (without Apache), these local rules will be ignored by the server.
Recommendation: For Nginx users, we strongly recommend enabling the Cloud Edge Defense (Cloudflare) feature. It provides the same "pre-execution" blocking benefits but works on any server environment since the blocking happens in the cloud.

= What is AbuseIPDB Protection and how does it work? =

AbuseIPDB is a global, crowdsourced project that tracks and reports malicious IP addresses in real-time. Our new integration allows the plugin to check the reputation of a new, unknown visitor against this database on their first visit. If the IP has been recently reported by others for activities like hacking, spam, or brute-force attacks, and its "abuse confidence score" is above your configured threshold, the plugin will block it instantly. This acts as a proactive shield against known bad actors, stopping them before they even have a chance to test your defenses. You can enable it and add your free API key under `Security > Settings > Threat Intelligence`.

= What is "Known Bot Verification"? =
This is an advanced security feature that checks if visitors claiming to be from major search engines (like Googlebot) are legitimate. It performs a DNS lookup to verify their IP address. If the check fails, the visitor is identified as an "impersonator" and receives a high threat score, preventing them from exploiting the trust given to real crawlers. This feature is enabled by default under `Settings > Core Protections`.

= What is "Verify Monitoring Bots (IP List)"? =
This feature ensures your uptime monitoring services (like UptimeRobot, Pingdom, StatusCake, etc.) can always reach your site to check its status. By automatically downloading and updating official IP lists from these providers, the plugin safely whitelists them from rate limiting or blocking without exposing your site to attackers who might spoof their user agents.

= What is "Trusted Proxies" and why do I need it? =
This is a critical security feature that prevents IP spoofing. If your site is behind a service like Cloudflare, Varnish, or another reverse proxy, the server's direct connection IP (`REMOTE_ADDR`) will always be the proxy's IP, not the visitor's. The real visitor IP is sent in an HTTP header (e.g., `CF-Connecting-IP`). An attacker can fake this header. The "Trusted Proxies" setting tells the plugin: "Only trust these headers if the request comes from an IP address I know is my proxy." You can use the one-click **Quick Add** buttons for official Cloudflare, Fastly, or QUIC.cloud CIDR ranges (or manually add custom IPs, CIDR ranges, or ASNs) under `Security > Settings > IP Detection`.

= What is Geo-Challenge? How is it different from Geoblocking? =
**Geoblocking** is a hard block. It shows a "403 Access Denied" page to visitors from selected countries.
**Geo-Challenge** is a soft block. It shows a quick, automated JavaScript test to visitors from selected countries. Legitimate humans pass instantly, while most bots are stopped. This is useful for regions you are suspicious of but do not want to block entirely. You can, for example, block Country A and challenge Country B. You can configure it in `Security > Settings > Core Protections`.

= What is the difference between Automatic and Managed JS Challenge Modes? =
**Automatic (Transparent execution):** The plugin runs a silent Proof-of-Work (PoW) mathematical challenge in the background. If the visitor's browser solves it within 5 seconds, they are automatically redirected to their destination without needing to click anything. Great for a frictionless user experience.
**Managed (Human interaction required):** The visitor must manually click a checkbox ("I am human") and optionally wait a few seconds. This mode is the ultimate defense against advanced headless browsers and intelligent bots that can solve mathematical scripts but cannot simulate human mouse interactions.

= How do I solve issues with the JavaScript challenge and caching plugins? =
The JavaScript challenge (used by Geo-Challenge, Signature Engine, and Endpoint Lockdown) requires dynamic content. Aggressive page caching can interfere with it. If you experience issues (like a challenge loop or a "Verification failed" error), you must configure your caching plugin (e.g., WP Rocket, WP Fastest Cache, LiteSpeed Cache) to **NOT** cache pages for visitors who do not have the `advaipbl_js_verified` cookie. Most caching plugins have a setting like "Never cache pages that use this cookie."

= How do I solve issues with the JavaScript challenge and cookie consent (RGPD/GDPR) plugins? =
Cookie consent plugins (like CookieYes) may block our security cookie from being set. To fix this, you must go into your cookie plugin's settings and classify the cookie named `advaipbl_js_verified` as **"Strictly Necessary"** or "Essential". This will allow the security challenge to function correctly.

= What is the new "Local Database" Geolocation Method? =
For maximum performance, the plugin offers two ways to identify an IP's location (`Security > Settings > Geolocation`):
1.  **Real-time API (Default):** Easy to set up and great for most websites.
2.  **Local Database (Highest Performance):** Downloads the MaxMind GeoLite2 database to your server for instant, offline lookups with zero external API calls. Recommended for high-traffic sites. Requires a free MaxMind license key.

= How do I set up Two-Factor Authentication (2FA)? =
1.  **Admin:** Go to `Security > Settings > Login & User Protection` and enable 2FA globally. You can also enforce it for specific user roles.
2.  **User:** Go to your WordPress Profile page. You will find a new section to set up 2FA by scanning a QR code with an authenticator app and saving your backup codes.

= What is the "Attack Signature Engine"? =
This is an advanced defense that stops botnets by blocking the attacker's "fingerprint" (signature), not just their IP. It works in three phases you can enable in `Security > Settings > Signature Engine`: Logging, Analysis (a background task that finds patterns), and Blocking (presents a JS challenge to malicious signatures). You can manage detected signatures in `IP Management > Blocked Signatures`.

= What is the difference between the WAF, Signature Engine, and Advanced Rules? =

Think of them as three layers of defense:
1.  **WAF (Web Application Firewall):** The simplest layer. It blocks requests based on simple malicious patterns (e.g., `union select`). It's fast and stops common, generic attacks.
2.  **Attack Signature Engine:** The automated layer. It looks for patterns of attack from many different IPs (botnets) and blocks the attack's "fingerprint" (signature) for all visitors. You don't create these rules; the plugin does.
3.  **Advanced Rules Engine:** The manual control layer. This is where *you* build your own specific, multi-conditional rules. For example: "IF the visitor is from China AND is trying to access `/wp-admin/` THEN Block them permanently." It gives you the ultimate power to create a security policy tailored exactly to your site's needs.

= How should I configure the plugin for my specific website? =

While every website's security needs are unique, here is a general guide to get you started based on your site's profile. For a deep dive into every feature, please consult our [Comprehensive Feature Guide](https://advaipbl.com/comprehensive-feature-guide-advanced-ip-blocker/).

**1. Essential First Steps (For ALL Websites)**

No matter your site type, do these three things immediately after installation to ensure a strong baseline security without locking yourself out:

*   **Whitelist Your IPs:** Go to `Security > Dashboard > System Status` and use the one-click buttons to add your current IP and your server's IP to the whitelist. This is the most critical step.
*   **Activate Trap Defenses:** Go to `Security > Blocking Rules`, and in the "User Agents" and "Honeypot URLs" tabs, copy the suggested lists into the active blocklist text areas. This provides immediate protection from thousands of common bots.
*   **Enable Logging:** Go to `Security > Settings > General` and ensure "Enable Logging" is turned on. This gives you the visibility you need to understand what is happening on your site.

**2. Recommended Profiles**

Once the essentials are done, tailor the configuration to your site type:

**For a Standard Blog or Business Website:**
Your main goal is to block automated threats without affecting administrators.
*   **Enable the IP Trust & Threat Scoring System:** This is the smartest way to block bad actors contextually. The default point values are an excellent starting point. (Found in `Settings > IP Trust & Threat Scoring`).
*   **Enable the WAF and Rate Limiting:** These are powerful proactive defenses. (Found in `Settings > Core Protections` and `Threshold Blocking`).
*   **Enable Spamhaus ASN Protection:** Let the plugin automatically block thousands of known malicious networks for you. (Found in `Settings > Core Protections`).

**For an E-commerce or Membership Site (WooCommerce, etc.):**
You need to protect your site while ensuring legitimate customers from around the world are never blocked.
*   **Enable Two-Factor Authentication (2FA):** This is the single best way to protect administrator and shop manager accounts. Enforce it for these roles in `Settings > Login & User Protection`.
*   **Use Geo-Challenge Instead of Geoblocking:** If you receive attacks from a specific country but also have customers there, use the Geo-Challenge feature instead of a hard block. This will stop bots without affecting human users.
*   **CRITICAL: DO NOT USE "Whitelist Login Access".** This feature will lock out your customers.
*   **WAF Exclusions:** Double-check that URLs for your payment gateways (like Stripe or PayPal webhooks) are in the WAF exclusion list to ensure payments are processed correctly.

**For Any Site Using a CDN or Reverse Proxy (like Cloudflare):**
Your top priority is ensuring the plugin detects the correct visitor IP address.
*   **Configure Trusted Proxies:** Go to `Security > Settings > IP Detection` and use the one-click **Quick Add** preset to insert official Cloudflare, Fastly, or QUIC.cloud CIDR ranges (or add your reverse proxy's IPs/CIDRs manually). This is essential for the accuracy of all other security features.

= How can I protect a non-WordPress folder on my site? =

This plugin includes an advanced "Edge Firewall Mode" that allows you to extend its protection to any PHP script on your server. This is perfect for securing custom applications or directories that are not managed by WordPress. To enable it, you need to add a single line of code to the beginning of the PHP file you want to protect. This manual step ensures that the protection is explicit and works on any server environment. For a complete step-by-step guide, please see our documentation: [How to Protect Non-WordPress Folders](https://advaipbl.com/edge-firewall-mode/).

= What are HTTP Security Headers and why do I need them? =
HTTP Security Headers are instructions sent by your website to the visitor's browser. They tell the browser how to behave to prevent specific types of attacks.
*   **HSTS:** Forces the browser to use a secure HTTPS connection.
*   **X-Frame-Options:** Prevents other sites from embedding your site in an iframe (Clickjacking protection).
*   **X-Content-Type-Options:** Prevents the browser from "guessing" the file type (MIME sniffing protection).
*   **Permissions-Policy:** Controls which features (camera, mic, etc.) legitimate sites can use.
You can configure all of these (and more!) in `Security > Settings > Security Headers`.

= What does the "Username Blocking" feature do? =
It allows you to create aggressive, targeted rules to block login attempts based on the username provided. For example, if you know you never use the username "admin", you can create a rule: **IF Username IS "admin" THEN Block**. This stops brute-force attacks instantly before they can even guess a password.

= Why was the "Direct File Access" warning added for the loader file? =
We improved our security compliance checks. The `advaipbl-loader.php` file is a special file designed to run outside of WordPress in "Edge Mode". We added a specific security check to ensure it can only be run via the `auto_prepend_file` mechanism and cannot be accessed directly by a browser, further hardening the plugin against probing.


== Screenshots ==

1. The new Security Dashboard with real-time charts and a Live Attack Map.
2. Modern and intuitive two-level navigation system for easy access to all features.
3. The main Settings page to configure all protection modules like WAF and Rate Limiting.
4. Powerful Web Application Firewall (WAF) with recommended rules.
5. Block entire networks with ASN Blocking, powered by the Spamhaus list.
6. Detailed Blocked IPs table with the "View Map" modal in action.
7. Country Blocking (Geoblocking) and Geo-Challenge with user-friendly selectors and smart warnings.
8. Unified Security Log with a powerful filter to analyze all attack events.
9. Active User Session Management to monitor and terminate logged-in users.
10. Full WP-CLI support documentation, accessible from the "About" tab.
11. An example of a professional HTML email notification.
12. The new "Trusted Proxies" setting for advanced anti-spoofing protection.
13. IP Trust & Threat Scoring System.
14. Attack Signature Engine.
15. The new Two-Factor Authentication (2FA) setup section in the user profile.
16. The 2FA Management tab for administrators, showing user status and reset actions.
17. The 2FA prompt on the WordPress login screen after entering a correct password.
18. The new HTTP Security Headers manager.
19. The new AIB Network manager.
20. The new AbuseIPDB Api manager.

== Upgrade Notice ==

= 8.13.29 =
Adds Critical Admin & Privilege Escalation Alerts (Email & Push), native Telegram Bot API webhook support, Advanced Rules Dry-Run ("Log Only") simulation mode, Firewall & Proxy Diagnostics with 1-click Anonymized Support Report, legacy MySQL 5.5 compatibility, and optimized WP-Cron sync frequencies.

== Changelog ==

= 8.13.29 =
* **NEW FEATURE (Critical Admin & Privilege Escalation Alerts):** Added immediate security notifications (Email, Push Webhooks, or Both, with an optional dedicated agency security email) under **Settings -> Internal Security & Forensics**. Triggers instantly when a new Administrator is created, a user is promoted to Administrator, public registration (`users_can_register`) is enabled, `default_role` is set to Administrator, or an Administrator logs in from a new country.
* **NEW FEATURE & SECURITY (Native Telegram Bot API & Webhook Hardening):** Added built-in support for official Telegram Bot API URLs (`api.telegram.org/bot.../sendMessage?chat_id=...`, including optional `message_thread_id` for forum topics) in Push Notifications with native HTML formatting (`parse_mode: HTML`) alongside Slack, Discord, and Microsoft Teams. Hardened outbound webhook delivery against SSRF by enforcing strict `https://` URLs, switching to `wp_safe_remote_post()` with `redirection => 0`, `sslverify => true`, and `timeout => 5`, and masking secret webhook tokens before logging errors.
* **NEW FEATURE (Advanced Rules Dry-Run / Simulation Mode):** Added a `Log Only (Simulate / Dry-Run)` action to the Advanced Rules Engine so administrators can test complex rules in production—recording matches in Security Logs and rule hit counters—without blocking or challenging legitimate traffic.
* **NEW FEATURE (Firewall & Proxy Diagnostics + Support Report):** Expanded Local Site Scan with three instant diagnostic checks (Proxy & Whitelist health, active security/WAF plugin conflict detection, and internal DB/FIM/OPcache verification) plus a one-click **Copy Anonymized Support Report** button that excludes domains, IPs, emails, and tokens.
* **PERFORMANCE & API OPTIMIZATION (WP-Cron Frequencies):** Rescheduled queued Community Threat Reports (`advaipbl_community_report_event_v2`) from 6 hours to **hourly** (with randomized jitter) for faster global threat intelligence updates, while reducing passive version-check polling for Zero-Day WAF rules to **every 2 hours** (`advaipbl_2_hours`) and FIM signatures to **every 6 hours** (`advaipbl_6_hours`).
* **COMPATIBILITY & RESILIENCE (Legacy Database & Cooldown):** Changed `advaipbl_activity_log.timestamp` to `TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP` for full compatibility with older MySQL 5.5 / MariaDB servers, and added a 15-minute transient cooldown (`advaipbl_db_check_cooldown`) to `check_database_update()` to prevent repeated `dbDelta()` retries on every admin request.
* **ENHANCEMENT (Documentation & Cleanup):** Added direct contextual help links to the new Push Notifications and FIM documentation guides on `advaipbl.com`, and extended `uninstall.php` to clean up all `advaipbl_%` user meta keys on plugin removal.

= 8.13.28 =
* **RESILIENCE & COMPATIBILITY (FIM Graceful Degradation):** Moved `includes/class-advaipbl-fim-engine.php` from mandatory core initialization to conditional loading. If a server-side antivirus or malware scanner (such as Imunify360, cPGuard, BitNinja, or ClamAV) quarantines that file as a false positive, Advanced IP Blocker now continues operating normally (WAF, Rate Limiting, Geo-blocking, Login Protection, 2FA, and basic file checksum verification remain active) instead of halting with a initialization failure.
* **UI & UX (Plugin-Scoped Notice & Persistent Dismiss):** Added a clear warning notice shown exclusively inside Advanced IP Blocker admin pages when `class-advaipbl-fim-engine.php` is missing—respecting third-party notice suppression while including a nonce-protected **Dismiss permanently** option stored per user. Also added dedicated inline status notices in the File Integrity Monitor dashboard and under **Settings -> Internal Security & Forensics**.
* **PERFORMANCE (Cron & Sync Guard):** Automatically pauses and unschedules background malware signature synchronization (`advaipbl_fim_signatures_sync_event` and `advaipbl_fim_signatures_version_check_event`) whenever `ADVAIPBL_FIM_Engine` is unavailable.

= 8.13.27 =
* **BUGFIX & SECURITY (Active User Sessions / Proxy IP Resolution):** Added `sync_real_ip_on_auth_cookie()` hooked to `set_auth_cookie` to update newly created WordPress session tokens with the resolved real client IP (`get_client_ip()` via Trusted Proxies) using `WP_Session_Tokens` public APIs, preventing Cloudflare or reverse-proxy IPs from appearing in Active User Sessions even on servers without Nginx `real_ip` configured.
* **NEW FEATURE (Active User Sessions Control):** Added individual session termination (**Close Session**) alongside **Close All** for multi-device users, plus a **Current** badge to clearly identify the administrator's active session and prevent accidental self-logout.
* **ENHANCEMENT (Device Detection):** Upgraded `parse_user_agent()` to accurately identify modern Chromium browsers (`Edge`, `Opera`, `Samsung Internet`), iOS browsers (`CriOS`, `FxiOS`), and `ChromeOS`, and added a tooltip displaying the full `User-Agent` string on hover.
* **ENHANCEMENT (Trusted Proxies & CDN Manager):** Switched default Trusted Proxies and the Cloudflare Quick Add preset from ASNs to official Cloudflare IPv4/IPv6 CIDRs (shared via `ADVAIPBL_CDN_Manager::get_cloudflare_cidrs()`), removed the discontinued StackPath preset, added line-by-line deduplication in Quick Add, and implemented `fetch_provider_ips()` for Cloudflare, Fastly, and QUIC.cloud.
* **ENHANCEMENT (Audit Log & 2FA):** Successful 2FA step-2 logins in `handle_login_action()` now record `user_login` events in the Activity Audit Log cleanly without triggering duplicate third-party `wp_login` side effects.

= 8.13.26 =
* **NEW FEATURE (Developer Filter / White-Label):** Introduced the `advaipbl_show_branding` WordPress filter (`true` by default) and centralized branding rendering via `ADVAIPBL_Main::get_branding_html()`. Administrators and agencies can now cleanly disable the footer attribution (`Performance & security by Advanced IP Blocker`) globally or selectively by context (`block_page`, `login_whitelist`, `login_geo`, `js_challenge`, `captcha`) without modifying core plugin files.
* **PERFORMANCE & OPTIMIZATION (Database Size):** Reduced the default `Log Retention (days)` value from **30 days to 15 days** across core defaults, settings UI, audit log cleanup, and challenge metrics retention to prevent excessive database growth on shared hosting environments while keeping existing user-configured retention values intact.

= 8.13.25 =
* **SECURITY (REST API User Protection):** Migrated user endpoint protection to `rest_pre_dispatch` with strict 403 Forbidden responses for anonymous requests to `/wp/v2/users`, integrated with Threat Score scoring when Strict Author Scan Block is active, and enforced aggressive anti-cache HTTP headers (`Cache-Control: private, no-cache, no-store, must-revalidate`, `X-Accel-Expires: 0`) to prevent intermediate proxies (Varnish, Fastly, Cloudflare, Nginx) from caching and exposing unauthenticated user lists.
* **SECURITY (Data Leak Prevention):** Implemented automated sanitization on all public REST API post types (`rest_prepare_{post_type}`) to strip embedded author links and objects (`_embedded.author`) from post queries, neutralizing username discovery through `?_embed`.
* **SECURITY (Author Scan Protection):** Enhanced author enumeration detection to intercept both numeric ID queries (`?author=X`) and author slug queries (`?author_name=X`), accompanied by anti-cache headers.
* **SECURITY (Whitelist & Proxy Isolation):** Hardened the IP whitelist to reject loopback addresses (`127.0.0.1`, `::1`) from being manually added as general whitelisted IPs, preventing reverse-proxy header spoofing and unintended authorization bypasses in multi-tier server architectures (Cloudflare, Varnish, Nginx). Includes automatic migration (`auto_migrate_8_13_25`) to clean legacy loopback entries from the whitelist while keeping them safely in Trusted Proxies.
* **PERFORMANCE & RESILIENCE (Community Sync & Diagnostics):** Implemented client-side concurrency mutex locks and a 2-hour minimum cooldown between automatic scheduled synchronizations to prevent broken or aggressive visitor-triggered WP-Cron loops from overwhelming the central API. Added `If-None-Match` / ETag support to accept `304 Not Modified` responses without re-downloading identical feeds, and gracefully handled HTTP 429 rate-limiting responses with clear diagnostic warnings in the General Log and automatic cooldown backoff.
* **ENHANCEMENT (Telemetry & Diagnostic Logging):** Enriched Central API HTTP 429 rate-limiting events in General Log across Community Blocklist and WAF/FIM version check endpoints. Log entries now capture the exact request endpoint path, server error response body, and `Retry-After` header interval for streamlined auditing and support troubleshooting, fully backed by internationalization (`.pot`).
* **ENHANCEMENT (Remote Notices UI):** Redesigned the remote security advisories layout with an automatic 2-column container, official local dashboard icon (`assets/img/icon-256x256.png`), and backward-compatible support for dual aligned action buttons (primary and secondary).
* **SECURITY (Cloud WAF Signatures):** Deployed 4 new cloud-synced Zero-Day WAF rules and signatures to defend against critical RCE and arbitrary file upload vulnerabilities in The Grid (CVE-2026-94169) and YOOtheme Pro (CVE-2026-102785).

= 8.13.24 =
* **SECURITY (WAF & Advanced Rules Engine):** Hardened request URI and query string normalization, path exclusion parsing, and challenge session evaluation to ensure consistent enforcement of blocking, scoring, and rate-limiting rules across all request contexts.
* **SECURITY (Access Control):** Strengthened capability verification (`advaipbl_manage_settings`) across WordPress Settings API groups, admin actions, File Integrity Monitor operations, and background task runners for strict role-based isolation.
* **SECURITY (Network & Proxy Handling):** Improved multi-hop proxy header parsing (`X-Forwarded-For`) and enforced strict TLS certificate verification on outbound remote advisory connections.
* **PERFORMANCE & STABILITY:** Capped raw HTTP body inspection (`php://input`) to 128 KB in the WAF and Advanced Rules engines to prevent excessive memory consumption during oversized POST requests, improved regex pattern preservation when saving custom rules in the admin UI, and implemented safe PCRE2 batch compilation in the File Integrity Monitor (FIM) regex scanner.
* **SECURITY (Whitelist & Anti-Lockout):** Added multi-layer whitelist and active administrator session verification before dispatching IP blocks to Cloudflare Edge or queueing reports for the AIB Community Network, and ensured automatic Cloudflare rule removal when an IP is whitelisted.

= 8.13.23 =
* **SECURITY (.htaccess & Anti-Lockout):** Enforced strict whitelist filtering in Apache `.htaccess` rule generation, guaranteeing that whitelisted IPs (administrator sessions, search engine bots, loopback) are never written into server-level deny directives. Fixed uninstallation and deactivation routines to cleanly and unconditionally remove `# BEGIN Advanced IP Blocker` directives, and hardened unblock routines to purge stale records even if an IP was already listed in the whitelist.
* **SECURITY (Import / Export):** Hardened Settings Import/Export against accidental lockouts. Excluded whitelisted and active administrator IPs from exported blocked IP tables, rejected whitelisted IPs during table restoration, enforced automatic admin unblocking and whitelist validation post-import, sanitized API keys (Turnstile/hCaptcha) from templates, isolated site-specific secrets, enforced strict upload validation (`is_uploaded_file()`) with a 10MB limit, and added UTF-8 BOM tolerance.
* **ENHANCEMENT (Cloud Edge Defense):** Hardened Cloudflare edge rule uninstallation in `uninstall.php`. Added PHP execution time extension (`set_time_limit(300)`), streamlined request timeouts, and implemented rate-limiting delays (`usleep(30000)`) to ensure clean, uninterrupted edge firewall rule deletion without timing out during complete plugin removal.
* **SECURITY (Advisories):** Expanded the Remote Notices system (`ADVAIPBL_Remote_Notices`) with WordPress Core version rule matching (`target_wp_rule`) to dynamically alert administrators about critical core vulnerabilities affecting specific release branches (e.g., WP 7.1.3 RCE upgrade vulnerability), and added automatic BOM stripping to ensure reliable JSON parsing.
* **BUGFIX (Uninstaller):** Ensured 100% clean data deletion in `uninstall.php` when "Delete Data on Uninstall" is enabled. Added missing File Integrity Monitor baseline version (`advaipbl_fim_baseline_version`) and live feed token to the purge routine, and added a wildcard database sweep (`advaipbl_%` and `advanced-ip-blocker_%`) to guarantee no orphaned options remain in `wp_options`.
* **BUGFIX (UI/UX):** Resolved duplicate admin notices on fresh installations and settings pages by removing redundant template invocations, eliminating duplicate hook registrations, and adding static execution guards to ensure every admin notice and telemetry banner renders strictly once per request.
* **NEW FEATURE (WP-CLI):** Added dedicated `wp advaipbl panic <status|on|off|mode>` subcommand, allowing system administrators to inspect, manually engage (emergency DDoS JS challenge), or cancel Distributed Attack Protection (Auto-Panic) directly from the terminal.
* **NEW FEATURE (WP-CLI):** Added dedicated `wp advaipbl hardening <status|enable|disable> [feature]` subcommand to audit and toggle WordPress Core Hardening protections (PHP in Uploads, File Editor, Application Passwords, WP Version, ImageMagick) via CLI.
* **NEW FEATURE (WP-CLI):** Added dedicated `wp advaipbl cache <purge|flush|status>` subcommand to safely inspect and purge temporary block transients, rate-limiting counters, and security metrics buffers without affecting permanent rule lists.
* **ENHANCEMENT (WP-CLI):** Redesigned `wp advaipbl status` into a comprehensive categorized report covering all modules (Emergency Defense, Firewall & WAF, Threat Feeds & Geo, Access & Auth, Hardening, and Forensics) with real-time attack alerts.
* **ENHANCEMENT (WP-CLI):** Enhanced `wp advaipbl config get` to seamlessly merge database options with core plugin default settings, ensuring accurate runtime configuration inspection even on fresh installations, and added `--search` and format support.
* **ENHANCEMENT (WP-CLI):** Improved `wp advaipbl config set` with natural boolean toggle recognition (`on`/`off`/`true`/`false`) and robust array parsing for geoblocking and role restrictions.
* **UI/UX:** Updated the "WP-CLI Interface" documentation modal in the Credits / About tab with the complete and categorized command reference.

= 8.13.22 =
* **NEW FEATURE:** Added dedicated WP-CLI administrator management subcommand (`wp advaipbl admin <list|allow|remove|reset>`) allowing administrators to view, authorize, remove, or reset access to the plugin dashboard directly via terminal.
* **ENHANCEMENT:** Added automatic fail-safe recovery and `deleted_user` hook cleanup for Authorized Administrators (`allowed_admin_users`). If all authorized administrator accounts are deleted from WordPress, the plugin automatically restores access to active administrators with `manage_options`, preventing permanent orphaned lockouts while strictly maintaining access restrictions when authorized admins exist.
* **ENHANCEMENT:** Improved WP-CLI `config set` parsing for array-based options (`allowed_admin_users`, `tfa_force_roles`), adding support for comma-separated values, JSON arrays, and clearing restrictions using `none` or `empty` without triggering PHP array-to-string notices.
* **SECURITY:** Updated Site Health & Security Scanner PHP version classification to match official PHP lifecycle policies (<8.2 flagged as Critical/EOL with no security support, 8.2 as Warning, 8.3/8.4/8.5+ as Good/Active).
* **ENHANCEMENT:** Fixed child theme handling in Vulnerability Audit. When child themes are installed, the scanner now inspects the parent theme's actual version rather than sending the child theme's local version, preventing false positive vulnerability alerts and clearly displaying child-to-parent relationships in the UI.
* **UI/UX:** Enhanced Dashboard "Challenges Overview" chart breakdown. Out of total challenges served, the chart now accurately depicts the challenge outcomes: Verified Humans (Passed), Failed Attempts, and Unsolved/Dropped Bots (automated threats stopped before executing JavaScript), eliminating redundant slices.
* **ENHANCEMENT:** Improved "Advanced Rules Hits" widget with real-time metrics buffer aggregation and graceful empty-state messaging when no rules have been triggered.

= 8.13.21 =
* **NEW FEATURE:** Enhanced Remote Security Advisories (`ADVAIPBL_Remote_Notices`) with intelligent local environment filtering, allowing security alerts to target specific vulnerable PHP branches (including EOL branches) or specific installed/active plugins and themes by slug and version threshold.
* **ENHANCEMENT:** Linked File Integrity Monitor (FIM) critical file modification email alerts to the master "Enable Email Notifications" toggle (`enable_email_notifications`) for consistent centralized email notification control.
* **UI/UX:** Clarified the "Enable Email Notifications" setting description to indicate that it governs both IP block notifications and system/security event alerts (such as AbuseIPDB quota warnings and FIM alerts).

= 8.13.20 =
* **SECURITY:** Hardened Two-Factor Authentication (2FA) by enforcing on-demand initialization of `ADVAIPBL_2FA_Manager` across all authentication contexts (including frontend login forms like WooCommerce `/my-account/` and custom login URLs), adding server-side expiration (`advaipbl_2fa_step1_expires`) to Step-1 interim tokens, and automatically revoking Step-1 tokens upon reaching the brute-force lockout threshold.
* **SECURITY:** Upgraded the native JavaScript Challenge engine (Automatic & Managed modes) from static arithmetic to a cryptographic FNV-1a 32-bit Proof-of-Work (PoW) challenge with split-seed reconstruction, headless browser detection (`navigator.webdriver`), trusted DOM event verification (`event.isTrusted`), IP/mode HMAC binding, minimum execution time enforcement, and anti-replay protection.
* **BUGFIX:** Fixed IPv6 geolocation failures when using the MaxMind GeoLite2 Local Database by adding fallback resolution to `registeredCountry`, `representedCountry`, and `GeoLite2-Country.mmdb`, as well as triggering external API fallback when local records only contain ASN data without a country code.
* **BUGFIX:** Resolved a File Integrity Monitor (FIM) false-positive alert on subdirectory WordPress installations (where `siteurl` and `home` differ) caused by `.htaccess` path resolution mismatches between the `.htaccess` Firewall Manager (root `/.htaccess`) and the FIM scanner (`ABSPATH . '.htaccess'`).
* **ENHANCEMENT:** Hardened root `.htaccess` path resolution in `ADVAIPBL_Htaccess_Manager` to deterministically compute the home directory from `ABSPATH` across frontend, WP-Cron, and CLI execution contexts.
* **BUGFIX:** Removed a duplicate warning log entry when a JS Challenge verification fails.

= 8.13.19 =
* **ENHANCEMENT:** File Integrity Monitor (FIM) now captures cryptographic hash and file size deltas (e.g., `old_size` -> `new_size`, `old_hash` -> `new_hash`) in alert emails and the Audit Log, helping administrators instantly distinguish between byte-level line-ending changes and file modifications.
* **ENHANCEMENT:** Added file size tracking to the baseline snapshots (`advaipbl_fim_baseline_hashes`) with full backward compatibility for existing installations.
* **BUGFIX:** Fixed an issue in the FIM baseline updater where newly discovered or added files were not being committed to the stored baseline.

= 8.13.18 =
* **BUGFIX:** Resolved File Integrity Monitor (FIM) false-positive alert loop where updated baseline hashes were not committed after sending modification alerts for critical files (wp-config.php and .htaccess).
* **NEW FEATURE:** Added a one-click "Reset Baseline Hashes" button in Internal Security settings allowing administrators to immediately re-synchronize FIM snapshots after making legitimate server modifications.
* **ENHANCEMENT:** Added support for `wp-config.php` located in the parent directory above the WordPress root (standard WordPress hardening architecture).
* **ENHANCEMENT:** Enhanced path normalization and matching in the File Verifier engine across Apache, Nginx, and Windows server environments.

= 8.13.17 =
* **PERFORMANCE:** Optimized Security Dashboard map loading during large DDoS and botnet attacks. The live attack map now pre-sorts and limits attack events to the 200 most recent entries before performing geolocation lookups, completely eliminating 30-second PHP execution timeouts and AJAX errors when thousands of IPs are blocked.
* **UI/UX:** Updated the Security Dashboard map widget title to "Live Attack Map (Latest 200 Attacks)" to clearly differentiate the rendered map markers from the total blocked IPs counter badge.

= 8.13.16 =
* **Security (Critical):** Fixed an Authentication Bypass vulnerability where users with Two-Factor Authentication (2FA) enabled could bypass 2FA checks via XML-RPC using their standard password.
* **Security:** Hardened the 2FA authentication flow by migrating the interim Step-1 token from URL parameters to a secure, HttpOnly cookie, preventing token leakage in server access logs and browser history.
* **Enhancement:** Integrated the 'Login Whitelist Block' restriction into the core Threat Score engine. Repeated unauthorized login attempts now accumulate points and trigger network-level bans (Cloudflare/.htaccess).
* **Feature:** Added 'Login Whitelist Block' to the Threat Score configuration UI so administrators can customize the penalty points.
* **Fix:** Corrected a visual bug in the Security Audit Log where access rejections (such as Login Whitelist, Geo-blocking) were erroneously displayed as "Blocked: Permanent". They are now accurately labeled as "Request Rejected".
* **Fix:** Fixed an issue where the attacker's IP was displayed as "N/A" in the Security Log for Login Whitelist block events.

= 8.13.15 =
* **Security:** Enhanced 2FA brute-force protection. Administrators can now configure the "Max 2FA Failures" and "Lockout Duration" directly from the Login Security settings.
* **Security:** Differentiated generic login failures from 2FA failures. The Audit Log now flags failed 2FA attempts as "Critical - Password Compromised" instead of generic invalid credentials.

= 8.13.14 =
* **Security (Critical):** Fixed an Authentication Bypass vulnerability in the Two-Factor Authentication (2FA) login flow.
* **Security:** Implemented strict anti-brute-force rate limiting for 2FA TOTP verification (accounts are temporarily locked for 15 minutes after 5 failed attempts).
* **Security:** Failed 2FA attempts now correctly trigger the native WordPress wp_login_failed hook, ensuring compatibility with server-level IP banning tools like Fail2Ban.
* **I18n:** Added missing translation strings for the new 2FA security prompts to the .pot file.

= 8.13.13 =
* **COMPATIBILITY:** Full Nginx Environment Support. The plugin now intelligently detects Nginx servers and automatically adapts its UI to disable unsupported `.htaccess` features in the Setup Wizard and Settings pages.
* **ENHANCEMENT:** Added a built-in Nginx Vhost snippet generator. Nginx users are now provided with exact copy-paste configuration rules to protect sensitive plugin directories and block malicious PHP execution in the uploads folder.
* **ENHANCEMENT:** The HTTP Security Headers module now explicitly notifies Nginx users of its dynamic PHP fallback mechanism and provides guidance for static file protection.
* **ENHANCEMENT:** The System Status dashboard now accurately reports `.htaccess` core file permission checks as 'Not Applicable' on Nginx servers instead of showing misleading errors.
* **BUGFIX:** Resolved a critical MySQL syntax error triggered during the "Unblock All IPs" and expired IP cleanup routines, caused by a misplaced code validation comment inside the database query.

= 8.13.12 =
* **NEW FEATURE:** Zero-Day Advanced Telemetry. The dashboard now tracks exact analytics (`first_seen`, `unique_ips`, `unique_sites`) for each blocked Zero-Day attack to provide deeper threat intelligence.
* **NEW FEATURE:** Manual Sync for the Community Defense Network. Added a "Sync Now" button with AJAX feedback to manually force the latest community threat feed update.
* **ENHANCEMENT:** Advanced Rules Engine can now seamlessly parse and flatten `multipart/form-data` payloads (including `$_FILES`), drastically improving the interception of Arbitrary File Upload zero-day exploits.
* **ENHANCEMENT:** Increased the responsiveness of the Remote Security Notices synchronization by updating the local cron interval from 24 hours to 6 hours.
* **BUGFIX:** Implemented an API transient lock for the Wordfence Vulnerability Importer to protect the free tier API quota from being suspended by repetitive WP-Cron executions.
* **ENHANCEMENT:** Integrated the "Whitelist Login Countries" feature with the Threat Scoring Engine. Failed login attempts from unauthorized countries now accumulate threat score points (default: 25) instead of just showing a soft block, leading to an automatic hard block for persistent bots.
* **OPTIMIZATION:** Drastically improved WordPress Admin performance by implementing a Smart Transient Cache system for database pagination `COUNT()` queries. This allows viewing the full history of millions of records (e.g. 100,000+ pages) without crashing the server or triggering MySQL 'Slow Queries'.
* **BUGFIX/OPTIMIZATION:** Resolved 'API Required' map errors on the IP Inspector tab by replacing the CARTO map tiles with an embedded OpenStreetMap iframe. This change also eliminates unnecessary map-related Javascript (Leaflet) from loading on this tab, improving dashboard performance.
* **BUGFIX:** Fixed an issue where critical plugin notifications (AIB Alerts, Force 2FA, Setup Wizard, and Threat Feed Status) were being incorrectly suppressed within the plugin's own dashboard pages.

= 8.13.11 =
* **SECURITY:** Implemented a new internal authentication header (`X-AIB-Auth`) across all API endpoints to improve communication security and bypass restrictive firewall/CGI configurations that strip standard authorization headers.
* **ENHANCEMENT:** Added version tracking parameters to all API requests to ensure better backward compatibility and diagnostic capabilities with the central server.
* **BUGFIX:** Resolved a critical MySQL `max_allowed_packet` error that caused the File Integrity Monitor (FIM) malware signatures synchronization to fail on local environments (like XAMPP) and restrictive shared hosting. Signatures are now smartly chunked into smaller payloads before being saved to the database.

= 8.13.10 =
* **ENHANCEMENT:** Upgraded the Advanced WAF Rules Engine to use `apache_request_headers()` as a fallback, ensuring sensitive headers (like `Authorization`) can be evaluated even on restrictive Apache/LiteSpeed environments that hide them from `$_SERVER`.
* **BUGFIX:** Added the fallback header to the V4 Community Blocklist fetch routine to ensure API tokens are reliably transmitted and bypass strict CGI server configurations.

= 8.13.9 =
* **NEW FEATURE:** Introduced a Remote Admin Notifications system. You will now receive important security alerts, zero-day warnings, and feature updates directly in your WordPress dashboard without needing a plugin update.
* **ENHANCEMENT:** True 'Hybrid' Dual-Logging for Telemetry. Telemetry events are now reliably tracked in the database without altering or duplicating the native `debug.log` formats.
* **BUGFIX:** Fixed a UI layout issue in the Security Logs where massive Captured Request Payloads (like reCAPTCHA tokens) stretched the container horizontally. Added proper CSS word-wrapping.
* **BUGFIX:** Resolved a PHP Fatal Error caused by a missing variable (`$stripe_webhook_ips`) during array merging for immune IPs.
* **TWEAK:** Added Redsys and Paddle to the global immune IPs list to prevent accidental blocks on legitimate payment webhooks.


= 8.13.8 =
* **SECURITY:** Added Zero-Day WAF protection against the Bookly AI IDOR vulnerability (CVE-2026-89063) via Advanced Rate Limiting.
* **BUGFIX:** Resolved a PHP Fatal Error (500 Internal Server Error) triggered by the Advanced Rules engine when a rate limit (`429`) action was executed.
* **BUGFIX:** Fixed an issue where Advanced Rule rate limit blocks were not being displayed in the Security Logs dashboard.

= 8.13.7 =
* **SECURITY:** Patched a critical Arbitrary File Move (Path Traversal) vulnerability in the File Integrity Monitor quarantine endpoint.
* **SECURITY:** Added strict IP-based transient rate limiting to legacy V1 and V2 telemetry endpoints to prevent database poisoning and bot spam.
* **SECURITY:** Security Audit completed. Verified 100% CSRF (Nonce) and Privilege Escalation protection across all 40+ AJAX and Admin Post endpoints.
* **BUGFIX:** Fixed WAF payload parsing for `multipart/form-data` to accurately block zero-day exploits hidden in file uploads.

= 8.13.6 =
* **NEW FEATURE:** Rate Limiting in Advanced Rules. You can now apply granular rate limits (reqs/secs) to specific URIs or payloads.
* **NEW FEATURE:** Dynamic Rate Limit Fallbacks. Define custom penalty actions (e.g., Turnstile Challenge, 403 Block, or 429 Slow Down) when a rate limit is exceeded.
* **ENHANCEMENT:** Hardened Zero-Day WAF Generic rules for XSS and SQLi to drastically reduce false positives on valid payloads.
* **BUGFIX:** Fixed a pagination bug in the Advanced Rules UI that prevented editing rules on pages 2 and beyond.
* **BUGFIX:** Fixed a CSS layout issue where very long Regex payloads caused the action buttons to break out of their container.
* **BUGFIX:** Patched the rules evaluation engine loop that caused premature termination on non-blocking actions.

= 8.13.5 =
* **PERFORMANCE:** Massive 200x speed optimization in the File Integrity Monitor (FIM). Over 10,000 RegEx malware signatures are now compiled dynamically into a single unified pattern to prevent Deep Scan timeouts.
* **NEW FEATURE:** FIM now automatically quarantines highly confident threats (MD5 & SHA256 matches) immediately upon detection, accompanied by an automatic email/push notification alert.
* **NEW FEATURE:** Added a configurable "Deep Scan Chunk Size" setting under Internal Security. Users on shared hosting can now lower the batch size to completely prevent server execution timeouts during deep scans.
* **SECURITY:** Built a new anti-breakage safeguard into the FIM Engine. The scanner strictly protects WordPress core files (e.g., wp-config.php, index.php), active themes, and plugins from being auto-quarantined to prevent site downtime.
* **BUGFIX:** Resolved a false-positive issue in FIM caused by structural changes in the upstream signatures payload format.
* **TWEAK:** Expanded default FIM exclusions to include safe cache/backup directories (advaipbl-backups, redux, wpforms) to prevent empty index.php false positives.
* **SECURITY:** Added Zero-Day WAF rules.

= 8.13.4 =
*   **ENHANCEMENT:** Added a new "User-Agent URI Exclusions" text box in Settings. Site administrators can now specify particular URIs (like `/wp-json/`) that will completely bypass User-Agent blocking and scoring, providing granular control for APIs and webhooks.
*   **BUGFIX:** Unified the default User-Agent blocked list structure. The UI now dynamically syncs with the core configuration to guarantee both lists always reflect the same active protections, preventing legacy tools from being erroneously restored.
*   **BUGFIX:** Fixed an issue where the "Whitelist Login Access" engine failed to generate a Security Log event when blocking a request. Added a dedicated "Login Whitelist" filter to the Security Logs UI.
*   **ENHANCEMENT:** Standardized the plugin's branding signature ("Performance & security by Advanced IP Blocker") across all blocking screens, Captchas, and JS Challenges to improve brand visibility and consistency.
*   **TWEAK:** Optimized the early-init login restrictions (Whitelist and Geo-blocking) to bypass the threat scoring system and 403-challenge interceptions, instantly blocking attackers and saving server resources.

= 8.13.3 =
*   **SECURITY:** Added Zero-Day WAF rules for recent critical vulnerabilities including All-in-One WP Migration SQLi (CVE-2026-19949) and Gravity Forms Arbitrary File Upload (CVE-2026-19513).
*   **ENHANCEMENT:** Advanced Rules Import/Export now intelligently filters out dynamically synced Cloud Zero-Day Rules (`ar_zd_`) to prevent rule duplication and false positives across different sites, automatically triggering a background cloud sync after import.
*   **NEW FEATURE:** Fully self-documented WP-CLI Interface. The plugin's command-line interface now includes comprehensive help screens (`## SYNOPSIS`, `## OPTIONS`, and `## EXAMPLES`) for all commands, automatically parsed by WP-CLI.
*   **ENHANCEMENT:** Updated the "Key Features Overview" panel in the Credits tab to include our newest security modules: File Integrity Monitoring (FIM), Manual Integrity Scanner, Advanced Rules Cloud Sync, and Comprehensive Audit Logging.
*   **ENHANCEMENT:** The "WP-CLI Interface" section in the plugin's dashboard now displays a complete, logically grouped list of all available CLI commands to help system administrators automate their workflows.
*   **ENHANCEMENT:** Rebuilt and synchronized the official plugin translation template (`.pot` file) to include all the new user interface strings.
*   **BUGFIX:** Removed legitimate Android OS signatures (`okhttp`, `Dalvik/`) and developer tools (`Go-http-client`, `PostmanRuntime`) from the default blocked User-Agent list to prevent false positive bans on mobile users and APIs.
*   **BUGFIX:** Resolved WPCS warnings related to the `DONOTCACHEPAGE` constant across multiple challenge and verification classes.

= 8.13.2 =
*   **HOTFIX:** Refactored the File Integrity Monitor engine to fetch malware signatures dynamically from the Central API and store them in the database. This prevents the plugin's internal malware dictionary from triggering false positives in server-side antiviruses (e.g., CPGuard, Imunify360).
*   **NEW FEATURE:** Added a "Manage Whitelist" UI to the FIM Dashboard for manually excluding files from scans.
*   **ENHANCEMENT:** The FIM scanner now automatically ignores the plugin's own directory to prevent false positives caused by security-related localization strings.

= 8.13.1 =
*   **HOTFIX:** Refactored the File Integrity Monitor engine to store malware signatures as ASCII integer arrays. This eliminates false positives caused by server-side antiviruses (like CPGuard or Imunify360) incorrectly flagging the plugin's internal malware dictionary during static scans.

= 8.13.0 =
*   **NEW FEATURE:** File Integrity Monitor (Phase 2): Uploads Malware Scanner. The FIM now extends beyond core files to recursively scan the `wp-content/uploads/` directory for suspicious executable files (e.g., hidden `.php` shells), alerting administrators immediately without causing false positives on legitimate index files.
*   **NEW FEATURE:** Quarantine Vault. A secure backend interface to safely encrypt and isolate malicious or suspicious files detected by the File Integrity Monitor, preventing them from being executed by attackers while preserving them for forensic analysis.
*   **NEW FEATURE:** Advanced Payload Logging. The WAF and Block engines now capture, sanitize, and log the raw HTTP payload (POST data) of malicious requests, providing invaluable context for administrators investigating complex attacks like SQL injections or XSS.
*   **ENHANCEMENT:** The FIM alert notification system now dynamically checks your security configuration and will append a highly visible recommendation to enable "Block PHP in Uploads" if an anomaly is detected and the feature is currently disabled.
*   **ENHANCEMENT:** FIM alert emails now feature color-coded event types for improved scannability (e.g., orange for suspicious files, red for deleted core files).
*   **ENHANCEMENT:** Modernized Admin UI. Redesigned all configuration inputs across the plugin to feature dynamic floating labels, sleek borderless designs, and premium dark background filters for a better user experience.
*   **ENHANCEMENT:** Optimized Local WAF Rules. Refined the default and suggested regular expressions (e.g. Path Traversal) to be highly precise, eliminating false positives caused by overly aggressive legacy patterns (like `/?author=` or trailing hyphens).
*   **BUGFIX:** Resolved a persistent PHPCS linting error (`OutputNotEscaped`) in the WAF status tag renderer.
