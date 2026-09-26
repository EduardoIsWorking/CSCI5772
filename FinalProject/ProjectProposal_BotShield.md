# CSCI 5772 Final Project Proposal
### 1. BotShield: Behavioral and Device-Based Detection of Automated Purchasing Bots
**Team:** Eduardo Galvez

**Project Summary:** Develop a security system for e-commerce platforms that detects and mitigates automated purchasing bots attempting to acquire limited-release products by analyzing device identity, request behavior, and purchasing patterns.
### 2. Security Problem and Motivation
Limited-release products can become difficult for legitimate customers to purchase when automated bots rapidly monitor inventory and submit purchasing requests as soon as products become available. This project was motivated by my recent experience attempting to purchase the The Legend of Zelda: Ocarina of Time Nintendo Switch 2 Edition console system. Despite monitoring multiple retailers and attempting to purchase the system when additional batches of inventory were released, the product repeatedly sold out extremely quickly. This experience raised the question of how automated buyers are able to acquire limited inventory so quickly and whether the purchasing systems could identify and prevent the automated behavior responsible.

Scalping is the practice of using automated or other high-speed purchasing methods to acquire limited-availability products, often with the intention of reselling them at a higher price.

This project addresses the security problem of automated abuse of e-commerce purchasing systems, specifically the automated acquisition or "scalping" of limited inventory. The protected assets are limited product inventory and fair access to the purchasing system for legitimate customers. The project will focus on detecting automated purchasing behavior rather than determining whether an individual intends to resell a product.
### 3. Threat Model
The attacker is a bot operator attempting to acquire multiple units of a limited-release product before legitimate customers can complete purchases. The attacker may control multiple accounts and devices and may generate high-frequency requests, repeatedly attempt checkout, rotate device or network identifiers, or attempt to imitate normal user behavior. In scope are automated inventory monitoring, rapid purchase attempts, account/device abuse, and behavioral evasion. Actual resale activity, payment fraud, compromise of the retailer's infrastructure, and attacks against third-party systems are out of scope.
### 4. Proposed Security Solution and Contribution
I will build BotShield, a detection and mitigation system that combines device identification with behavioral anomaly detection. The system will analyze characteristics such as request frequency, timing between actions, account activity, concurrent requests, device identifiers, and purchasing behavior to calculate an automated-bot risk score. Suspicious activity can receive progressively stronger controls, including request throttling, temporary purchasing restrictions, or additional verification.
The primary contribution will be a system that combines device-based identification and behavioral analysis to detect purchasing bots that may evade conventional rate limiting by distributing activity across multiple accounts or devices.
### 5. Technical Implementation Plan
The project will use a simulated e-commerce environment containing a client application, authentication system, inventory service, and purchase API. Python will be used to implement the detection system and generate controlled legitimate-user and automated-bot traffic. A database will record account, device, request, and transaction telemetry.
The minimum working prototype will be capable of distinguishing legitimate and automated clients and applying rate limiting or purchasing restrictions based on the calculated risk score.
### 6. Evaluation Plan
The system will be evaluated using controlled attacks against the simulated store. Attack scenarios will include:
- A single automated purchasing bot
- Multiple accounts using the same device
- Multiple accounts using different device identities
- High-frequency inventory requests
- Parallel checkout attempts
- Bots attempting to imitate legitimate request timing
- Legitimate users interacting with the system normally

The primary baseline will be a conventional rate-limiting system without behavioral or device-based detection. Evaluation metrics will include bot detection rate, false-positive rate, attacker detection time, number of products acquired by automated attackers, and performance overhead/latency introduced by BotShield.
### 7. Team and References
Eduardo Galvez: System architecture, bot simulation, detection mechanism, implementation, attack testing, and quantitative evaluation.

**References:**
1. OWASP Automated Threats to Web Applications (OAT). This project provides the threat-modeling framework for automated abuse of web applications and specifically identifies OAT-005: Scalping/Inventory Hoarding as an automated threat. BotShield will use this framework to define the attack scenarios and defensive controls. *(https://owasp.org/projects/automated-threats-to-web-applications)*
1. OWASP Bot Management and Anti-Automation Cheat Sheet. This will provide guidance for the implementation of rate limiting, identity/device signals, behavioral detection, purchase limits, queuing, monitoring, and graduated responses to automated activity. *(https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html)*
1. FingerprintJS BotD. This open-source bot-detection library will serve as an existing system for comparison and as a reference for browser/device-based automation detection. BotD detects common browser automation frameworks such as Selenium and Playwright. *(https://github.com/fingerprintjs/botd)*
1. Python, SQLite/PostgreSQL, and Playwright. These tools will be used to implement the simulated e-commerce environment, generate controlled legitimate and automated traffic, store telemetry, and conduct reproducible attack/defense experiments.