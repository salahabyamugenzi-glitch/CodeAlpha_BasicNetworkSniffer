# Phishing Awareness Training — Interactive Security Module

A complete, self-contained, single-file HTML/CSS/JavaScript web-based training module designed to educate employees and users on identifying, resisting, and reporting modern phishing attacks.

## Overview

**Phishing Awareness Training** delivers an engaging, corporate-ready learning experience with zero external dependencies. All styles, inline SVG icons, and interactive logic reside in a single HTML file (`phishing.html`), allowing it to run offline, in any modern browser, or on any static intranet/LMS host.

## Module Structure (5 Progressive Sections)

The training tracks learner progress via a sticky top progress bar, a 5-step interactive navigation stepper, and **Previous / Next** controls:

1. **What is Phishing? (Modern Threat Landscape)**  
   Highlights why phishing remains a top initial access vector and how generative AI has modernized attacks.  
   Includes 4 interactive, keyboard-accessible 3D flip-cards covering:
   - Email Phishing
   - Smishing (SMS)
   - Vishing (Phone & AI Voice)
   - Quishing (QR Codes)

2. **Spotting Phishing Emails & Fake Websites (Interactive Inspector)**  
   Provides a realistic, AI-polished corporate phishing email alongside a spoofed Microsoft 365 login page.  
   Features 6 clickable red-flag hotspots:
   - Domain Spoofing (Typosquatting)
   - Mismatched Reply-To Address
   - Generic Greeting + Urgency
   - Deceptive Lookalike Link
   - HTTPS Padlock on a Spoofed URL
   - Cloned Login Form / `.html` Attachment  
   Tracks discovered clues (`0 / 6`) with a live detail sidebar and a **Reveal All** option.

3. **Social Engineering Tactics**  
   Breaks down the four primary psychological triggers attackers exploit:
   - Urgency
   - Authority
   - Fear & Consequences
   - Curiosity & Reward  
   Each tactic is paired with a realistic workplace scenario and an actionable countermove.

4. **Best Practices & Defense Playbook**  
   Presents the memorable 3-step response framework: **Pause → Verify → Report**.  
   Includes an interactive 6-item **Daily Security Habits Checklist** covering:
   - Phishing-resistant MFA
   - Link hovering
   - Password managers
   - HTTPS domain verification
   - QR code previewing
   - Rapid incident reporting

5. **Interactive "Spot the Phish" Quiz**  
   A 5-question scenario-based assessment mixing **Real vs. Fake** URL/header comparisons and **What Would You Do Next?** decisions.  
   Features:
   - Instant explanations after every answer
   - Live score tracking
   - Final score summary with key takeaways
   - **Retake Quiz** button

## Quick Start

1. Save the module code as `phishing.html`.
2. Double-click `phishing.html` to open it in any modern web browser (Chrome, Edge, Firefox, or Safari) — no build tools, package managers, or internet connection required.
3. *(Optional)* Deploy the file to an internal web server, SharePoint/intranet page, or Learning Management System (LMS) for organization-wide distribution.

## Customization

All visual tokens, content, and interactive datasets are self-contained within `phishing.html`:

- **Branding & Colors:** Update the CSS custom properties under `:root` (e.g., `--primary`, `--teal`, `--bg-page`) to match your organization’s brand palette.
- **Inspector Clues:** Edit the `cluesData` object in the `<script>` block to customize red-flag explanations or simulated domains.
- **Quiz Scenarios:** Modify or expand the `quizData` array in the `<script>` block to tailor questions to your organization’s policies and reporting channels.

## Technical Highlights & Accessibility

- **Zero External Assets:** Uses system font stacks and inline SVGs so nothing breaks in air-gapped or restricted corporate networks.
- **Responsive Layout:** Adapts cleanly across desktop, tablet, and mobile viewports.
- **Accessibility:** Includes semantic HTML landmarks, `aria-live` status regions, `aria-pressed` states, and full keyboard navigation (`Enter` / `Space`) for interactive flip-cards and controls.
- **No Dependencies:** Pure vanilla HTML, CSS, and JavaScript — no frameworks, no CDNs, no build step.

## License

This project is intended for educational and internal corporate training use.