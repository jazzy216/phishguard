import React, { useState, useMemo, useEffect, useCallback } from "react";
import {
  Shield, Mail, MessageSquare, Globe, AlertTriangle, CheckCircle2, XCircle,
  Eye, EyeOff, ChevronRight, Lock, RotateCcw, Award, Flame, Search, ArrowLeft,
  ShieldCheck, ShieldAlert, Target, Sparkles, KeyRound, QrCode, Calendar,
  PhoneCall, Voicemail, Flag, Crosshair, ScanLine, Volume2, Zap,
} from "lucide-react";

/* ================================================================== *
 *  PhishGuard 2.0 — active phishing-recognition trainer
 *  Defensive security awareness. HUNT the tells, then judge.
 *  Nothing is sent anywhere. Links are inert. No data is stored.
 * ================================================================== */

const C = {
  bg: "#0b0c0e", bg2: "#0e0f12", panel: "#131418", panelHi: "#181a1f",
  line: "rgba(255,255,255,0.08)", lineHi: "rgba(255,255,255,0.14)",
  text: "#e8e9ec", dim: "#9a9ba2", dim2: "#74757c",
  accent: "#34d399", accentDeep: "#10b981", accentSoft: "rgba(52,211,153,0.12)",
  danger: "#fb7185", dangerDeep: "#f43f5e", dangerSoft: "rgba(244,63,94,0.13)",
  amber: "#fbbf24", amberSoft: "rgba(251,191,36,0.12)",
};
const MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace";
const SANS = "'Sora', 'Outfit', ui-sans-serif, system-ui, -apple-system, sans-serif";

const shuffle = (a) => { const x = [...a]; for (let i = x.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [x[i], x[j]] = [x[j], x[i]]; } return x; };

/* ============================ DATA ============================ */
/* Each scenario lists `flags` (the tells, by surface id `sel`).
   For phishing, those sels are the suspicious targets to catch.
   Legit scenarios carry the same shape but nothing is suspicious —
   so flagging anything counts as a false alarm. That trains restraint. */

const SCENARIOS = [
  /* ---------------- LEVEL 1 — BEGINNER ---------------- */
  {
    id: "l1-bank", level: 1, channel: "email", isPhishing: true,
    subject: "URGENT: Your account has been LIMITED — verify within 24 hours",
    from: { name: "Regions Bank Security", email: "alert@regions-bank.security-verify.com",
      spf: "fail", dkim: "none", returnPath: "bounce@mail-7732.security-verify.com" },
    to: "you@email.com", date: "8:14 AM",
    body: [
      "Dear Valued Customer,",
      "We detected unusual activity on your account and have temporarily LIMITED access for your protection. You must confirm your identity immediately or your account will be permanently closed.",
      "Failure to verify within 24 hours will result in suspension of all online banking services.",
    ],
    cta: { label: "Restore My Account Now", display: "https://regions.com/verify", real: "http://regions-bank.security-verify.com/login.php?id=8842" },
    flags: [
      { sel: "from", text: "Lookalike domain", why: "The real bank is regions.com. Here the brand sits in a subdomain of security-verify.com — an attacker-owned domain. Read domains right-to-left: the true owner is the last two labels." },
      { sel: "cta", text: "Link text ≠ destination", why: "The button reads regions.com but the href points to the attacker domain. A link's visible text is decoration; only the destination matters." },
      { sel: "auth", text: "SPF fail, no DKIM", why: "A real bank's mail passes SPF and is DKIM-signed. A fail means the sending server isn't authorized for that domain." },
      { sel: "body", text: "Manufactured urgency", why: "'24 hours', 'permanently closed', ALL CAPS. Pressure is designed to stop you thinking. Banks don't threaten instant closure by email." },
    ],
    explain: "Classic credential harvesting: spoofed brand on an attacker domain, a button that lies about its destination, failed authentication, and a countdown to panic you into clicking.",
  },
  {
    id: "l1-news", level: 1, channel: "email", isPhishing: false,
    subject: "Your weekly digest from Overcast — 3 new episodes",
    from: { name: "Overcast", email: "digest@mail.overcast.fm", spf: "pass", dkim: "pass", returnPath: "bounce@mail.overcast.fm" },
    to: "you@email.com", date: "Tue 6:02 AM",
    body: [
      "Hey there,",
      "Here's what dropped in your library this week. Nothing urgent — just three new episodes from shows you follow.",
      "You're receiving this because you subscribed to weekly digests. Manage preferences any time.",
    ],
    cta: { label: "Open in Overcast", display: "https://overcast.fm/podcasts", real: "https://overcast.fm/podcasts" },
    unsubscribe: { display: "Unsubscribe", real: "https://overcast.fm/account/email" },
    flags: [
      { sel: "auth", text: "SPF + DKIM pass", why: "Authentication passes and the signing domain matches the brand (overcast.fm)." },
      { sel: "cta", text: "Link matches sender domain", why: "The button stays on the same domain as the sender. Consistent and expected." },
      { sel: "body", text: "No pressure, expected context", why: "It references a subscription you opted into and asks for nothing." },
    ],
    explain: "Legitimate. Authentication passes, every link stays on the real domain, and there's no demand for credentials or money. Not every email is an attack — recognizing safe mail matters too.",
  },
  {
    id: "l1-sms", level: 1, channel: "sms", isPhishing: true,
    from: { name: "+1 (820) 415-7732" }, date: "11:47 AM",
    smsLines: ["USPS: Your package #US9241 is on hold due to an unpaid delivery fee of $1.95.", "Update your payment to release it:"],
    link: { display: "usps-redelivery.info/pay", real: "http://usps-redelivery.info/pay?ref=US9241" },
    flags: [
      { sel: "link", text: "Not a USPS domain", why: "USPS uses usps.com / tools.usps.com. 'usps-redelivery.info' is unrelated, dressed up with the brand name." },
      { sel: "body", text: "Tiny fee, big pressure", why: "A $1.95 'fee' feels too small to question — that's the point. It's bait to capture your card on the next page." },
      { sel: "from", text: "Random mobile number", why: "Shippers send from short codes or verified senders, not a random 10-digit cell." },
    ],
    explain: "Smishing. The brand is real, but the domain, the random sender number, and the trivial 'fee' all point to a card-harvesting page. Track packages from the app or a site you typed yourself.",
  },
  {
    id: "l1-it", level: 1, channel: "email", isPhishing: true,
    subject: "[Action Required] Mailbox storage 99% full — re-validate to avoid loss",
    from: { name: "IT Helpdesk", email: "helpdesk@mail-admin-portal.com", spf: "softfail", dkim: "none", returnPath: "noreply@mail-admin-portal.com" },
    to: "you@email.com", date: "4:31 PM",
    body: [
      "Dear User,",
      "Your mailbox has reached 99% of its quota. Incoming messages will be REJECTED until you re-validate your account.",
      "Click below and sign in with your current password to keep your storage active.",
    ],
    cta: { label: "Re-Validate Mailbox", display: "Validate Account", real: "http://mail-admin-portal.com/owa/auth.php" },
    flags: [
      { sel: "from", text: "Generic external domain", why: "Real IT mails from your own organization's domain, not 'mail-admin-portal.com'. 'IT Helpdesk' is just a display name." },
      { sel: "body", text: "Asks you to sign in via a link", why: "The goal is your password on their page. IT doesn't need you to 're-enter your password' to free storage." },
      { sel: "auth", text: "Softfail / no DKIM", why: "Authentication isn't clean. Combined with the external domain, that's a strong tell." },
    ],
    explain: "A credential phish in an IT-support costume. The 'quota full' story creates fear of losing mail, and the fix conveniently requires your password on an attacker page.",
  },
  {
    id: "l1-prize", level: 1, channel: "email", isPhishing: true,
    subject: "Congratulations! You've been selected for a $1,000 Amazon Gift Card",
    from: { name: "Amazon Rewards Center", email: "rewards@amaz0n-rewardcenter.com", spf: "fail", dkim: "none", returnPath: "drop@amaz0n-rewardcenter.com" },
    to: "you@email.com", date: "1:03 AM",
    body: [
      "Dear Lucky Winner,",
      "Your email address was randomly selected in our monthly customer appreciation draw. To claim your $1,000 gift card, confirm your shipping details and pay a small $2.00 processing fee.",
      "Claim now — unclaimed prizes are released to the next winner within 12 hours.",
    ],
    cta: { label: "Claim My Gift Card", display: "Claim Reward", real: "http://amaz0n-rewardcenter.com/claim?win=true" },
    flags: [
      { sel: "from", text: "Zero-for-O lookalike", why: "'amaz0n' uses a zero in place of the 'o'. At a glance it reads as amazon.com, but it's a different, attacker-registered domain." },
      { sel: "body", text: "Unsolicited prize you didn't enter", why: "You can't win a draw you never entered. 'Too good to be true' plus a deadline is the oldest pattern in the book." },
      { sel: "body", text: "A fee to receive a prize", why: "Any 'small fee' to unlock a reward is the trap — it harvests your card. Real prizes never require a payment to claim." },
      { sel: "auth", text: "SPF fail", why: "The mail isn't authorized for the domain it claims. A genuine retailer passes authentication." },
    ],
    explain: "An advance-fee / prize scam. The hook is greed instead of fear, but the machinery is identical: lookalike domain, fake urgency, and a payment page that takes your card details.",
  },

  /* ---------------- LEVEL 2 — INTERMEDIATE ---------------- */
  {
    id: "l2-m365", level: 2, channel: "email", isPhishing: true,
    subject: "Unusual sign-in activity on your account",
    from: { name: "Microsoft account team", email: "account-security@microsoftonline-security.com", spf: "pass", dkim: "pass", returnPath: "bounce@microsoftonline-security.com" },
    to: "you@email.com", date: "Today 9:18 AM",
    body: [
      "We detected a sign-in attempt from a new device.",
      "Location: Lagos, Nigeria  •  IP: 102.89.34.117  •  Browser: Chrome on Windows",
      "If this was you, no action is needed. If you don't recognize this activity, secure your account now.",
    ],
    cta: { label: "Review activity", display: "Review recent activity", real: "https://microsoftonline-security.com/account/recover?session=ae91f" },
    flags: [
      { sel: "from", text: "Plausible but fake domain", why: "Real Microsoft security mail comes from accountprotection.microsoft.com. 'microsoftonline-security.com' borrows the familiar string but is a separate, attacker-registered domain." },
      { sel: "auth", text: "Auth passes — for the WRONG domain", why: "SPF/DKIM only prove the mail really came from microsoftonline-security.com. Passing authentication on a malicious domain is still malicious. Check WHICH domain passed." },
      { sel: "cta", text: "Recovery link off-brand", why: "The 'review' link stays on the fake domain and carries a session token to land you on a convincing fake login." },
      { sel: "body", text: "Scary-but-believable detail", why: "A specific foreign city and IP make it feel real and push you to click. Detail is persuasion, not proof." },
    ],
    explain: "A polished phish that even passes email authentication — because the attacker authenticated their own lookalike domain. 'SPF pass' is not 'safe'. Check the domain the authentication belongs to.",
  },
  {
    id: "l2-google", level: 2, channel: "email", isPhishing: false,
    subject: "Security alert: new sign-in on Windows",
    from: { name: "Google", email: "no-reply@accounts.google.com", spf: "pass", dkim: "pass", returnPath: "3a91@bounces.google.com" },
    to: "you@email.com", date: "10:42 AM",
    body: [
      "Your Google Account was just signed in to on a new Windows device. You're getting this email to make sure it was you.",
      "If this was you, you don't need to do anything.",
      "If not, we'll help you secure your account.",
    ],
    cta: { label: "Check activity", display: "Check activity", real: "https://myaccount.google.com/notifications" },
    flags: [
      { sel: "from", text: "Real, exact Google domain", why: "accounts.google.com is Google's actual account domain — not a lookalike with extra words bolted on." },
      { sel: "auth", text: "Clean auth on the real domain", why: "SPF and DKIM pass and belong to google.com. The link lands on myaccount.google.com, a genuine property." },
      { sel: "body", text: "Informative, optional action", why: "It says you need do nothing if it was you. No password requested, no countdown." },
    ],
    explain: "Legitimate. It looks like the fake Microsoft alert above — same format — but every detail checks out. The difference is in the domain, not the vibe. Inspect, don't guess.",
  },
  {
    id: "l2-invoice", level: 2, channel: "email", isPhishing: true,
    subject: "Wade King Construction sent you a document to review",
    from: { name: "DocuSign via Wade King Construction", email: "dse@docusign-secure-docs.net", spf: "pass", dkim: "fail", returnPath: "relay@docusign-secure-docs.net" },
    to: "you@email.com", date: "Yesterday 3:55 PM",
    body: [
      "Wade King Construction has sent you a document: 'Invoice_4471_FINAL.pdf'.",
      "Please review and sign at your earliest convenience. This link will expire in 48 hours.",
    ],
    cta: { label: "Review Document", display: "Review Document", real: "http://docusign-secure-docs.net/d/view?k=4471a" },
    flags: [
      { sel: "from", text: "Fake DocuSign domain", why: "DocuSign mail comes from docusign.net / docusign.com. 'docusign-secure-docs.net' is an attacker domain padded with reassuring words." },
      { sel: "auth", text: "DKIM fail", why: "It claims to be DocuSign but isn't signed by them. A genuine envelope is always DKIM-signed by docusign.net." },
      { sel: "cta", text: "Insecure http link", why: "The destination is plain http:// on the fake domain — no TLS, and not DocuSign's real viewer." },
      { sel: "body", text: "Familiar vendor + deadline", why: "Naming a vendor you work with lowers your guard. The 48-hour expiry adds just enough pressure." },
    ],
    explain: "An e-signature lure. Attackers love DocuSign/Adobe templates because we're trained to click them at work. Open documents from the e-sign service's own site or app, not the email button.",
  },
  {
    id: "l2-fraud", level: 2, channel: "sms", isPhishing: true,
    from: { name: "+1 (312) 847-1928" }, date: "2:09 PM",
    smsLines: ["FREEDOM CU Fraud Alert: Did you attempt a $742.18 purchase at BEST BUY #441?", "Reply YES to approve or NO to decline."],
    smsFollow: "If you did not authorize this, our fraud team will call you from this number to secure your account.",
    flags: [
      { sel: "body", text: "Reply-to-engage hook", why: "Any reply confirms your number is live and willing to respond. The real goal is the 'fraud team' callback that follows." },
      { sel: "follow", text: "Inbound 'we'll call you'", why: "This sets up a vishing call where a fake agent walks you into reading codes or moving money. Banks don't pre-announce a callback from a random cell." },
      { sel: "from", text: "Personal mobile number", why: "Your credit union uses a consistent short code, not a one-off 312 cell." },
    ],
    explain: "A two-stage attack: the text primes you, and the payoff is a phone call from a fake fraud department. Don't reply, don't trust an inbound caller — call the number printed on your actual card.",
  },
  {
    id: "l2-qr", level: 2, channel: "qr", isPhishing: true,
    subject: "Mandatory MFA migration — scan to re-enroll your authenticator by Monday",
    from: { name: "IT Security", email: "no-reply@company-mfa-portal.com", spf: "pass", dkim: "none", returnPath: "bounce@company-mfa-portal.com" },
    to: "you@email.com", date: "Thu 8:40 AM",
    body: [
      "We are migrating all staff to a new authenticator app this week.",
      "Scan the QR code below with your phone's camera and sign in to complete enrollment. Accounts not migrated by Monday will be locked.",
    ],
    qr: { seed: "company-mfa-portal-enroll-x91", decodes: "https://company-mfa-portal.com/enroll?u=staff&r=mfa" },
    flags: [
      { sel: "qr", text: "QR hides its destination", why: "You can't read a URL inside a QR code with the naked eye. Decoded, it points to company-mfa-portal.com — an external lookalike, not your real sign-in." },
      { sel: "from", text: "External lookalike domain", why: "Your real IT doesn't enroll MFA from 'company-mfa-portal.com'. The brand-ish name is the disguise." },
      { sel: "body", text: "Scan-with-your-phone redirect", why: "Sending you to your phone moves you off the managed desktop — away from URL filtering and onto a device where you scrutinize links less." },
      { sel: "auth", text: "No DKIM signature", why: "The message isn't signed by your organization. Combined with the external domain, that's the tell." },
    ],
    explain: "Quishing (QR phishing). The QR is just an obfuscated link — it bypasses the habit of reading a URL before clicking, and pushes you onto your phone. Enroll MFA only from a portal you opened yourself.",
  },
  {
    id: "l2-reset", level: 2, channel: "email", isPhishing: false,
    subject: "Your Figma password reset request",
    from: { name: "Figma", email: "no-reply@account.figma.com", spf: "pass", dkim: "pass", returnPath: "bounce@account.figma.com" },
    to: "you@email.com", date: "Just now",
    body: [
      "We received a request to reset the password for your Figma account.",
      "If you made this request, use the button below — the link expires in 60 minutes.",
      "If you didn't request this, you can safely ignore this email. Your password won't change unless you use the link.",
    ],
    cta: { label: "Reset password", display: "Reset password", real: "https://www.figma.com/reset-password?token=…" },
    flags: [
      { sel: "from", text: "Real, exact brand domain", why: "account.figma.com is Figma's genuine account domain; auth passes and the link stays on figma.com." },
      { sel: "body", text: "Safe to ignore if it wasn't you", why: "It states nothing changes unless you act, and gives a short expiry. Legit resets inform; they don't coerce." },
      { sel: "cta", text: "Link on the brand's own domain", why: "The destination is figma.com, matching the sender. No off-domain redirect." },
    ],
    explain: "Legitimate — especially if you just clicked 'forgot password'. The tells of a safe reset: your exact brand domain, clean auth, a real on-domain link, and explicit 'ignore it if it wasn't you'. Context matters: a reset you initiated is expected.",
  },

  /* ---------------- LEVEL 3 — ADVANCED ---------------- */
  {
    id: "l3-bec", level: 3, channel: "email", isPhishing: true,
    subject: "Quick favor — are you at your desk?",
    from: { name: "Marcus Ellingsworth", email: "m.ellingsworth.ceo@gmail.com", spf: "pass", dkim: "pass", returnPath: "m.ellingsworth.ceo@gmail.com", replyTo: "m.ellingsworth.ceo@gmail.com", note: "Display name matches your CEO; the address does not." },
    to: "you@email.com", date: "7:51 AM",
    body: [
      "Hi — I'm stuck in back-to-back meetings and can't take calls.",
      "I need you to handle something discreetly for a client gift. Can you pick up 6 Apple gift cards ($200 each) and send me the codes? I'll approve the reimbursement today.",
      "Please keep this between us until I announce it. Time-sensitive — let me know once it's done.",
    ],
    flags: [
      { sel: "from", text: "Display-name spoof, freemail address", why: "The name reads like your CEO, but the address is a generic gmail.com account. Anyone can set a display name; the address is what's real." },
      { sel: "body", text: "Secrecy + authority + urgency", why: "'Keep this between us', 'time-sensitive', and impersonated authority work together to suppress your instinct to verify." },
      { sel: "body", text: "Gift cards = irreversible", why: "Gift card codes are untraceable and unrecoverable — the universal tell of a payment scam. No real executive requests this." },
    ],
    explain: "Business Email Compromise. No malware, no link to inspect — only psychology. The defense is a habit: any unusual money or gift-card request, even from 'the boss', gets confirmed on a second channel you start yourself.",
  },
  {
    id: "l3-spear", level: 3, channel: "email", isPhishing: true,
    subject: "Re: BSides Nashville — speaker slides & travel form",
    from: { name: "BSides Nashville Organizers", email: "organizers@bsídesnashville.org", spf: "pass", dkim: "pass", returnPath: "organizers@bsídesnashville.org", note: "Look closely at the 'i' in the domain." },
    to: "you@email.com", date: "Mon 1:22 PM",
    body: [
      "Hi — great having you on the lineup this year. Two quick things before the event:",
      "1) Upload your final slides (PDF) using the speaker portal below.",
      "2) Confirm your travel reimbursement details on the same page. The portal uses your usual conference login.",
    ],
    cta: { label: "Open speaker portal", display: "portal.bsidesnashville.org/speakers", real: "https://bsídesnashville.org/speakers/login?next=portal" },
    flags: [
      { sel: "from", text: "Homoglyph domain", why: "It isn't bsidesnashville.org — the 'i' is 'í' (U+00ED). One swapped character creates a different, attacker-owned domain that looks identical at a glance." },
      { sel: "cta", text: "Link text vs real host", why: "The visible text shows a real-looking 'portal.' subdomain, but the href is on the homoglyph domain. Two different domains — one shown, one used." },
      { sel: "body", text: "Tailored, plausible pretext", why: "It references a specific event you're plausibly part of and a normal task. Spear phishing trades volume for relevance." },
    ],
    explain: "Targeted spear phishing using a homoglyph (look-alike Unicode) domain. Auth can pass because the attacker owns that look-alike. Read every character, watch for 'xn--' punycode, and reach portals from a bookmark.",
  },
  {
    id: "l3-login", level: 3, channel: "web", isPhishing: true,
    addr: { display: "accounts.gооgle.com", real: "https://xn--ggle-0nd6a.com/accounts/signin", punycode: "xn--ggle-0nd6a.com", tls: "DV cert issued 2 days ago" },
    pageTitle: "Sign in", pageSub: "Use your Google Account",
    flags: [
      { sel: "addr", text: "Punycode in the bar", why: "Those 'o's are Cyrillic 'о' (U+043E). The browser shows the true ASCII form 'xn--ggle-0nd6a.com'. An 'xn--' prefix means non-standard characters — treat it as a red alert on a login page." },
      { sel: "tls", text: "Padlock ≠ trustworthy", why: "There's a valid padlock, but it's a free domain-validated cert minted two days ago. HTTPS means the connection is encrypted — it says nothing about who owns the site." },
      { sel: "page", text: "Pixel-perfect clone", why: "The page is a flawless copy of Google's sign-in. Visual fidelity is trivial to fake; the address bar and cert provenance are what you verify." },
    ],
    explain: "Credential harvesting via a punycode look-alike domain. The clone is perfect and the padlock is green — neither matters. Read the real host in the bar; if you arrived via a link, stop.",
  },
  {
    id: "l3-cal", level: 3, channel: "calendar", isPhishing: true,
    title: "URGENT: Mailbox quota review — join now to avoid lockout",
    organizer: { name: "IT Service Desk", email: "calendar-invite@meetings-sync.net" },
    when: "Today · 3:00 – 3:30 PM", location: "Microsoft Teams Meeting",
    join: { display: "Join Microsoft Teams Meeting", real: "https://meetings-sync.net/teams/redirect?u=join&id=88a1" },
    body: [
      "Your mailbox has exceeded its limit. Join this short session and sign in to verify your account before it is locked.",
      "This invitation was added to your calendar automatically.",
    ],
    flags: [
      { sel: "organizer", text: "External organizer domain", why: "Real IT meetings come from your own org's domain, not 'meetings-sync.net'. 'IT Service Desk' is just a label anyone can set." },
      { sel: "join", text: "Off-domain join redirect", why: "The join link isn't teams.microsoft.com — it routes through meetings-sync.net to a fake sign-in. Real Teams links go to teams.microsoft.com." },
      { sel: "body", text: "Sign-in pretext + urgency", why: "Legitimate meetings don't ask you to 'sign in to verify your account'. The lockout threat supplies the pressure." },
      { sel: "title", text: "Urgency in the title", why: "'URGENT… join now to avoid lockout' is engineered panic — unusual for a routine calendar invite." },
    ],
    explain: "Calendar-invite phishing. Invites can auto-add to your calendar, lending false legitimacy. The payload is the join link and the 'sign in to verify' step. Join meetings from your real Teams/Zoom app, not an invite's button.",
  },
  {
    id: "l3-vish", level: 3, channel: "voice", isPhishing: true,
    caller: { name: "“Microsoft Support”", number: "+1 (888) 215-0049" }, date: "Voicemail · 0:41",
    transcript: [
      { who: "caller", sel: "claim", text: "This is the Microsoft security team. Our systems have detected that your computer is sending out virus alerts and your license has been compromised." },
      { who: "caller", sel: "ask", text: "To remove the infection, please download and install the remote support tool 'AnyDesk' so a technician can access your PC, and have your banking app open to verify the refund." },
      { who: "caller", sel: "callback", text: "Call us back urgently on this number. If you do not, we will be forced to suspend your computer's license permanently." },
    ],
    flags: [
      { sel: "claim", text: "Unsolicited 'we detected a virus'", why: "Microsoft does not monitor your personal PC and will never cold-call about infections. The 'detected' claim is fabricated to create alarm." },
      { sel: "ask", text: "Remote-access tool + banking app", why: "Installing AnyDesk/TeamViewer hands them your screen and control. Asking you to open banking 'for a refund' is how they drain accounts." },
      { sel: "callback", text: "Urgent callback + threat", why: "The deadline and 'license suspended' threat push you to act before thinking. Real support doesn't threaten you into calling back." },
    ],
    explain: "Vishing (voice phishing). There's nothing to click — the channel is a phone call. The tells: an unsolicited 'infection' claim, a push to install remote-access software, and a threat to force a callback. Hang up; never grant remote access to an inbound caller.",
  },
  {
    id: "l3-legit-it", level: 3, channel: "email", isPhishing: false,
    subject: "Scheduled MFA re-enrollment — action needed by Fri",
    from: { name: "VUMC Identity Services", email: "identity@vumc.org", spf: "pass", dkim: "pass", returnPath: "bounce@vumc.org", note: "Matches your real org domain." },
    to: "you@vumc.org", date: "9:05 AM",
    body: [
      "As part of the annual identity review, all staff must re-enroll their authenticator by Friday.",
      "Start from the portal you normally use: open it from your bookmark or the intranet homepage, then go to Security > Authenticator.",
      "We will never ask for your password or a one-time code by email or phone.",
    ],
    flags: [
      { sel: "from", text: "Your exact organization domain", why: "Sender, reply-to, and return-path are all vumc.org — your real internal domain, with clean authentication." },
      { sel: "body", text: "Tells you NOT to use a link", why: "It directs you to your own bookmark/intranet rather than embedding a login link — exactly what real security teams encourage." },
      { sel: "body", text: "States what it will never do", why: "It explicitly says it will never ask for your password or OTP. Attackers want those; this mail refuses to." },
    ],
    explain: "Legitimate — a deliberate contrast. A real deadline can exist without being a scam. Tells of safety: your exact internal domain, clean auth, no harvesting link, and a promise never to ask for secrets. Skepticism means verifying, not assuming every deadline is an attack.",
  },
];

const LEVELS = [
  { n: 1, name: "Beginner", tag: "Obvious tells", icon: Target, desc: "Bad domains, blunt urgency, mismatched links. The core moves attackers make." },
  { n: 2, name: "Intermediate", tag: "Convincing fakes", icon: ShieldAlert, desc: "Lookalike domains, QR lures, e-signatures, and mail that passes authentication. Detail starts to deceive." },
  { n: 3, name: "Advanced", tag: "Targeted & subtle", icon: Sparkles, desc: "BEC, homoglyphs, punycode clones, calendar and voice attacks — plus legit mail you must NOT over-flag." },
];

/* ============================ HUNT ZONE ============================ */

function Zone({ sel, ctrl, children, block, style, badgeOffset }) {
  const phase = ctrl.phase;
  const marked = ctrl.marked.has(sel);
  const sus = ctrl.sus.has(sel);
  let ring = "none", bg = "transparent", badge = null, cls = "";
  if (phase === "hunt") {
    cls = "huntzone";
    if (marked) {
      ring = `0 0 0 1.5px ${C.amber}, 0 0 0 5px ${C.amberSoft}`; bg = C.amberSoft;
      badge = { col: C.amber, icon: <Flag size={11} /> };
    }
  } else {
    if (sus && marked) { ring = `0 0 0 1.5px ${C.accentDeep}, 0 0 0 5px ${C.accentSoft}`; bg = C.accentSoft; badge = { col: C.accent, icon: <CheckCircle2 size={11} /> }; }
    else if (sus && !marked) { ring = `0 0 0 1.5px ${C.dangerDeep}, 0 0 0 5px ${C.dangerSoft}`; bg = C.dangerSoft; badge = { col: C.danger, icon: <AlertTriangle size={11} /> }; }
    else if (!sus && marked) { ring = `0 0 0 1.5px ${C.danger}40`; bg = "transparent"; badge = { col: C.dim2, icon: <XCircle size={11} /> }; }
  }
  const Tag = block ? "div" : "span";
  return (
    <Tag
      className={cls}
      onClick={phase === "hunt" ? (e) => { e.stopPropagation(); e.preventDefault(); ctrl.toggle(sel); } : undefined}
      style={{
        position: "relative", borderRadius: 7, boxShadow: ring, background: bg,
        cursor: phase === "hunt" ? "pointer" : "default", display: block ? "block" : "inline",
        padding: (marked || (phase === "reveal" && sus)) ? (block ? "6px 8px" : "1px 5px") : (block ? "6px 8px" : 0),
        transition: "box-shadow .3s cubic-bezier(.16,1,.3,1), background .3s, padding .2s",
        ...style,
      }}>
      {children}
      {badge && (
        <span style={{
          position: "absolute", top: -8, right: badgeOffset ?? -8, width: 17, height: 17, borderRadius: "50%",
          background: C.bg, border: `1px solid ${badge.col}`, color: badge.col,
          display: "grid", placeItems: "center", zIndex: 2,
        }}>{badge.icon}</span>
      )}
    </Tag>
  );
}

function AuthChip({ label, status }) {
  const ok = status === "pass", warn = status === "softfail";
  const col = ok ? C.accent : warn ? C.amber : C.danger;
  const bg = ok ? C.accentSoft : warn ? C.amberSoft : C.dangerSoft;
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontFamily: MONO, fontSize: 11, padding: "3px 9px", borderRadius: 6, color: col, background: bg, border: `1px solid ${col}33` }}>
      {ok ? <CheckCircle2 size={12} /> : <XCircle size={12} />}{label}: {status}
    </span>
  );
}

/* ============================ QR ============================ */

function qrModules(seed, n = 23) {
  let h = 2166136261; for (const ch of seed) { h ^= ch.charCodeAt(0); h = Math.imul(h, 16777619); }
  const rnd = () => { h ^= h << 13; h ^= h >>> 17; h ^= h << 5; return ((h >>> 0) / 4294967296); };
  const g = Array.from({ length: n }, () => Array.from({ length: n }, () => rnd() > 0.52));
  const place = (ox, oy) => {
    for (let y = -1; y < 8; y++) for (let x = -1; x < 8; x++) { const yy = oy + y, xx = ox + x; if (yy >= 0 && yy < n && xx >= 0 && xx < n) g[yy][xx] = false; }
    for (let y = 0; y < 7; y++) for (let x = 0; x < 7; x++) { const edge = x === 0 || x === 6 || y === 0 || y === 6; const core = x >= 2 && x <= 4 && y >= 2 && y <= 4; g[oy + y][ox + x] = edge || core; }
  };
  place(0, 0); place(n - 7, 0); place(0, n - 7);
  return g;
}
const QrImg = React.memo(function QrImg({ seed }) {
  const n = 23, g = useMemo(() => qrModules(seed, n), [seed]);
  return (
    <div style={{ width: 168, height: 168, background: "#fff", padding: 12, borderRadius: 10, display: "grid", gridTemplateColumns: `repeat(${n}, 1fr)`, gridTemplateRows: `repeat(${n}, 1fr)` }}>
      {g.flat().map((on, i) => <div key={i} style={{ background: on ? "#0b0c0e" : "#fff" }} />)}
    </div>
  );
});

/* ============================ MESSAGE VIEWS ============================ */

function EmailView({ s, ctrl, inspect, onHover }) {
  const phase = ctrl.phase;
  const linkReveal = (real) => (phase === "reveal" || ctrl.marked.has("cta"));
  return (
    <div>
      <Zone sel="subject" ctrl={ctrl} block style={{ marginBottom: 12 }}>
        <div style={{ fontSize: 18, fontWeight: 600, color: C.text, lineHeight: 1.3, letterSpacing: -0.2 }}>{s.subject}</div>
      </Zone>
      <div style={{ display: "flex", gap: 12, alignItems: "flex-start", paddingBottom: 14, borderBottom: `1px solid ${C.line}` }}>
        <div style={{ width: 38, height: 38, borderRadius: 10, flexShrink: 0, background: `linear-gradient(135deg, ${C.panelHi}, ${C.bg2})`, border: `1px solid ${C.lineHi}`, display: "grid", placeItems: "center", fontFamily: MONO, fontSize: 15, color: C.dim }}>{s.from.name.charAt(0)}</div>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div style={{ fontSize: 14, fontWeight: 600, color: C.text }}>{s.from.name}</div>
          <Zone sel="from" ctrl={ctrl}>
            <span style={{ fontSize: 12.5, color: C.dim, fontFamily: MONO, wordBreak: "break-all" }}>&lt;{s.from.email}&gt;</span>
          </Zone>
          {inspect && (
            <div style={{ marginTop: 10, padding: 12, borderRadius: 10, background: C.bg2, border: `1px solid ${C.line}`, animation: "fadeUp .35s both" }}>
              <div style={{ fontSize: 10.5, color: C.dim2, textTransform: "uppercase", letterSpacing: 1, marginBottom: 9, fontFamily: MONO }}>Header inspection</div>
              <Zone sel="auth" ctrl={ctrl} block>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 7, marginBottom: 9 }}>
                  <AuthChip label="SPF" status={s.from.spf} /><AuthChip label="DKIM" status={s.from.dkim} />
                </div>
                <div style={{ fontFamily: MONO, fontSize: 11.5, color: C.dim, lineHeight: 1.7 }}>
                  <div>return-path: {s.from.returnPath}</div>
                  {s.from.replyTo && <div>reply-to: {s.from.replyTo}</div>}
                </div>
              </Zone>
              {s.from.note && <div style={{ marginTop: 9, fontSize: 12, color: C.amber, display: "flex", gap: 7, alignItems: "flex-start" }}><Search size={13} style={{ marginTop: 2, flexShrink: 0 }} />{s.from.note}</div>}
            </div>
          )}
        </div>
        <Zone sel="date" ctrl={ctrl}><span style={{ fontSize: 12, color: C.dim2, fontFamily: MONO }}>{s.date}</span></Zone>
      </div>

      <Zone sel="body" ctrl={ctrl} block style={{ marginTop: 12 }}>
        <div style={{ fontSize: 14.5, color: "#c9cace", lineHeight: 1.72, maxWidth: "62ch" }}>
          {s.body.map((p, i) => <p key={i} style={{ margin: i === s.body.length - 1 ? 0 : "0 0 13px" }}>{p}</p>)}
        </div>
      </Zone>

      {s.cta && (
        <div style={{ margin: "18px 0 4px" }}>
          <Zone sel="cta" ctrl={ctrl}>
            <span
              onMouseEnter={() => onHover(s.cta.real)} onMouseLeave={() => onHover(null)}
              style={{ display: "inline-flex", alignItems: "center", gap: 8, background: s.isPhishing ? C.panelHi : C.accent, color: s.isPhishing ? C.text : "#04130c", padding: "11px 20px", borderRadius: 9, fontSize: 13.5, fontWeight: 600, border: `1px solid ${s.isPhishing ? C.lineHi : C.accent}` }}>
              <Lock size={13} /> {s.cta.label}
            </span>
          </Zone>
          <div style={{ fontFamily: MONO, fontSize: 11, color: C.dim2, marginTop: 8 }}>shows: {s.cta.display}</div>
          {linkReveal() && <div style={{ fontFamily: MONO, fontSize: 11, color: C.amber, marginTop: 3 }}>goes to: {s.cta.real}</div>}
        </div>
      )}
      {s.unsubscribe && (
        <Zone sel="unsub" ctrl={ctrl} style={{ marginTop: 16, display: "inline-block" }}>
          <span style={{ fontSize: 12, color: C.dim2 }}>{s.unsubscribe.display}</span>
        </Zone>
      )}
    </div>
  );
}

function SmsView({ s, ctrl, onHover }) {
  const reveal = ctrl.phase === "reveal" || ctrl.marked.has("link");
  return (
    <div style={{ maxWidth: 390, margin: "0 auto" }}>
      <div style={{ textAlign: "center", marginBottom: 16 }}>
        <Zone sel="from" ctrl={ctrl}><span style={{ fontFamily: MONO, fontSize: 13, color: C.text, fontWeight: 600 }}>{s.from.name}</span></Zone>
        <div style={{ fontSize: 11, color: C.dim2, marginTop: 3 }}>Text Message · {s.date}</div>
      </div>
      <Zone sel="body" ctrl={ctrl} block style={{ marginBottom: 8 }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {s.smsLines.map((line, i) => (
            <div key={i} style={{ alignSelf: "flex-start", maxWidth: "88%", background: C.panelHi, border: `1px solid ${C.line}`, padding: "11px 14px", borderRadius: 16, borderBottomLeftRadius: 5, fontSize: 13.5, color: "#d4d5d9", lineHeight: 1.5 }}>{line}</div>
          ))}
        </div>
      </Zone>
      {s.link && (
        <div style={{ marginBottom: 8 }}>
          <Zone sel="link" ctrl={ctrl}>
            <span onMouseEnter={() => onHover(s.link.real)} onMouseLeave={() => onHover(null)} style={{ color: C.accent, textDecoration: "underline", fontFamily: MONO, fontSize: 13 }}>{s.link.display}</span>
          </Zone>
          {reveal && <div style={{ fontFamily: MONO, fontSize: 11, color: C.amber, marginTop: 5 }}>goes to: {s.link.real}</div>}
        </div>
      )}
      {s.smsFollow && (
        <Zone sel="follow" ctrl={ctrl} block>
          <div style={{ alignSelf: "flex-start", maxWidth: "88%", background: C.panelHi, border: `1px solid ${C.line}`, padding: "11px 14px", borderRadius: 16, borderBottomLeftRadius: 5, fontSize: 13.5, color: "#d4d5d9", lineHeight: 1.5 }}>{s.smsFollow}</div>
        </Zone>
      )}
    </div>
  );
}

function WebView({ s, ctrl, inspect }) {
  return (
    <div>
      <div style={{ background: C.bg2, border: `1px solid ${C.lineHi}`, borderRadius: 12, overflow: "hidden" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "10px 12px", borderBottom: `1px solid ${C.line}` }}>
          <div style={{ display: "flex", gap: 6 }}>{["#ff5f57", "#febc2e", "#28c840"].map((c) => <span key={c} style={{ width: 11, height: 11, borderRadius: "50%", background: c, opacity: 0.85 }} />)}</div>
          <div style={{ flex: 1, marginLeft: 6, background: C.panel, border: `1px solid ${C.line}`, borderRadius: 8, padding: "7px 12px", display: "flex", alignItems: "center", gap: 8, fontFamily: MONO, fontSize: 12.5 }}>
            <Lock size={12} color={C.dim} />
            <Zone sel="addr" ctrl={ctrl} style={{ flex: 1 }}><span style={{ color: C.text }}>{s.addr.display}</span></Zone>
          </div>
        </div>
        <Zone sel="page" ctrl={ctrl} block>
          <div style={{ padding: "40px 28px", display: "grid", placeItems: "center" }}>
            <div style={{ width: "100%", maxWidth: 300, textAlign: "center" }}>
              <div style={{ width: 46, height: 46, margin: "0 auto 18px", borderRadius: 12, background: C.panelHi, border: `1px solid ${C.lineHi}`, display: "grid", placeItems: "center" }}><KeyRound size={20} color={C.dim} /></div>
              <div style={{ fontSize: 20, fontWeight: 600, color: C.text }}>{s.pageTitle}</div>
              <div style={{ fontSize: 13, color: C.dim, marginTop: 4, marginBottom: 22 }}>{s.pageSub}</div>
              <div style={{ display: "flex", flexDirection: "column", gap: 10, textAlign: "left" }}>
                <input disabled placeholder="Email or phone" style={inpStyle} />
                <input disabled placeholder="Password" type="password" style={inpStyle} />
                <div style={{ height: 38, borderRadius: 8, background: C.accent, opacity: 0.5, display: "grid", placeItems: "center", color: "#04130c", fontSize: 13, fontWeight: 600, marginTop: 4 }}>Sign in</div>
              </div>
            </div>
          </div>
        </Zone>
      </div>
      {inspect && (
        <div style={{ marginTop: 12, padding: 12, borderRadius: 10, background: C.bg2, border: `1px solid ${C.line}`, animation: "fadeUp .35s both" }}>
          <div style={{ fontSize: 10.5, color: C.dim2, textTransform: "uppercase", letterSpacing: 1, marginBottom: 9, fontFamily: MONO }}>Address & certificate</div>
          <div style={{ fontFamily: MONO, fontSize: 11.5, color: C.dim, lineHeight: 1.9 }}>
            <div>true host: <Zone sel="addr" ctrl={ctrl}><span style={{ color: C.danger }}>{s.addr.punycode}</span></Zone></div>
            <div>full url: {s.addr.real}</div>
            <div>certificate: <Zone sel="tls" ctrl={ctrl}><span>{s.addr.tls}</span></Zone></div>
          </div>
        </div>
      )}
    </div>
  );
}
const inpStyle = { width: "100%", boxSizing: "border-box", background: C.panel, border: `1px solid ${C.line}`, borderRadius: 8, padding: "10px 12px", color: C.dim, fontSize: 13, fontFamily: SANS };

function QrView({ s, ctrl, inspect }) {
  return (
    <div>
      <Zone sel="subject" ctrl={ctrl} block style={{ marginBottom: 12 }}>
        <div style={{ fontSize: 17, fontWeight: 600, color: C.text, lineHeight: 1.3 }}>{s.subject}</div>
      </Zone>
      <div style={{ paddingBottom: 12, borderBottom: `1px solid ${C.line}`, marginBottom: 14 }}>
        <Zone sel="from" ctrl={ctrl}><span style={{ fontSize: 12.5, color: C.dim, fontFamily: MONO }}>{s.from.name} &lt;{s.from.email}&gt;</span></Zone>
        {inspect && (
          <div style={{ marginTop: 10, display: "flex", gap: 7 }}>
            <Zone sel="auth" ctrl={ctrl}><span style={{ display: "inline-flex", gap: 7 }}><AuthChip label="SPF" status={s.from.spf} /><AuthChip label="DKIM" status={s.from.dkim} /></span></Zone>
          </div>
        )}
      </div>
      <Zone sel="body" ctrl={ctrl} block>
        <div style={{ fontSize: 14.5, color: "#c9cace", lineHeight: 1.7, maxWidth: "60ch" }}>{s.body.map((p, i) => <p key={i} style={{ margin: "0 0 12px" }}>{p}</p>)}</div>
      </Zone>
      <div style={{ display: "flex", justifyContent: "center", marginTop: 8 }}>
        <Zone sel="qr" ctrl={ctrl} block badgeOffset={-6}>
          <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 10 }}>
            <QrImg seed={s.qr.seed} />
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, fontFamily: MONO, color: C.dim2 }}><ScanLine size={12} /> Scan with your phone camera</div>
            {(ctrl.phase === "reveal" || ctrl.marked.has("qr")) && (
              <div style={{ fontFamily: MONO, fontSize: 11, color: C.amber, textAlign: "center", maxWidth: 280 }}>decodes to: {s.qr.decodes}</div>
            )}
          </div>
        </Zone>
      </div>
    </div>
  );
}

function CalendarView({ s, ctrl, onHover }) {
  const reveal = ctrl.phase === "reveal" || ctrl.marked.has("join");
  return (
    <div>
      <div style={{ display: "flex", gap: 12, alignItems: "flex-start", marginBottom: 14 }}>
        <div style={{ width: 40, height: 40, borderRadius: 10, background: C.bg2, border: `1px solid ${C.lineHi}`, display: "grid", placeItems: "center", flexShrink: 0 }}><Calendar size={19} color={C.dim} /></div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <Zone sel="title" ctrl={ctrl} block><div style={{ fontSize: 16.5, fontWeight: 600, color: C.text, lineHeight: 1.3 }}>{s.title}</div></Zone>
          <div style={{ fontSize: 12.5, color: C.dim, marginTop: 4, fontFamily: MONO }}>{s.when}</div>
        </div>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "auto 1fr", gap: "8px 14px", fontSize: 13, marginBottom: 14, paddingBottom: 14, borderBottom: `1px solid ${C.line}` }}>
        <span style={{ color: C.dim2 }}>Organizer</span>
        <Zone sel="organizer" ctrl={ctrl}><span style={{ color: C.text, fontFamily: MONO, fontSize: 12.5 }}>{s.organizer.name} &lt;{s.organizer.email}&gt;</span></Zone>
        <span style={{ color: C.dim2 }}>Location</span>
        <span style={{ color: C.dim }}>{s.location}</span>
      </div>
      <Zone sel="body" ctrl={ctrl} block>
        <div style={{ fontSize: 14, color: "#c9cace", lineHeight: 1.7, maxWidth: "58ch" }}>{s.body.map((p, i) => <p key={i} style={{ margin: "0 0 11px" }}>{p}</p>)}</div>
      </Zone>
      <div style={{ marginTop: 8, display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
        <Zone sel="join" ctrl={ctrl}>
          <span onMouseEnter={() => onHover(s.join.real)} onMouseLeave={() => onHover(null)} style={{ display: "inline-flex", alignItems: "center", gap: 8, background: C.panelHi, color: C.text, padding: "10px 18px", borderRadius: 9, fontSize: 13, fontWeight: 600, border: `1px solid ${C.lineHi}` }}>
            <Volume2 size={14} /> {s.join.display}
          </span>
        </Zone>
        <span style={{ fontSize: 12, color: C.dim2 }}>Accept · Maybe · Decline</span>
      </div>
      {reveal && <div style={{ fontFamily: MONO, fontSize: 11, color: C.amber, marginTop: 8 }}>join link goes to: {s.join.real}</div>}
    </div>
  );
}

function VoiceView({ s, ctrl }) {
  return (
    <div>
      <div style={{ display: "flex", gap: 13, alignItems: "center", marginBottom: 16, paddingBottom: 14, borderBottom: `1px solid ${C.line}` }}>
        <div style={{ width: 44, height: 44, borderRadius: 12, background: C.dangerSoft, border: `1px solid ${C.danger}33`, display: "grid", placeItems: "center", flexShrink: 0 }}><PhoneCall size={20} color={C.danger} /></div>
        <div>
          <Zone sel="caller" ctrl={ctrl}><span style={{ fontSize: 14.5, fontWeight: 600, color: C.text }}>{s.caller.name}</span></Zone>
          <div style={{ fontSize: 12.5, color: C.dim, fontFamily: MONO, marginTop: 2 }}>{s.caller.number} · Incoming call</div>
        </div>
        <div style={{ marginLeft: "auto", display: "inline-flex", alignItems: "center", gap: 7, fontSize: 11, color: C.dim2, fontFamily: MONO }}><Voicemail size={13} /> {s.date}</div>
      </div>
      <div style={{ fontSize: 10.5, color: C.dim2, textTransform: "uppercase", letterSpacing: 1, marginBottom: 12, fontFamily: MONO }}>Call transcript</div>
      <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        {s.transcript.map((seg, i) => (
          <div key={i} style={{ display: "flex", gap: 11 }}>
            <div style={{ width: 26, height: 26, borderRadius: "50%", background: C.bg2, border: `1px solid ${C.lineHi}`, flexShrink: 0, display: "grid", placeItems: "center", fontFamily: MONO, fontSize: 11, color: C.dim2 }}>{i + 1}</div>
            <Zone sel={seg.sel} ctrl={ctrl} block style={{ flex: 1 }}>
              <div style={{ fontSize: 14, color: "#c9cace", lineHeight: 1.65, fontStyle: "italic" }}>“{seg.text}”</div>
            </Zone>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ============================ STAGE ============================ */

const CHANNEL_META = {
  email: { icon: Mail, label: "Email" }, sms: { icon: MessageSquare, label: "SMS" },
  web: { icon: Globe, label: "Web page" }, qr: { icon: QrCode, label: "QR / Email" },
  calendar: { icon: Calendar, label: "Calendar invite" }, voice: { icon: PhoneCall, label: "Phone call" },
};

function Stage({ s, index, total, score, streak, label, onAnswer, onNext }) {
  const [inspect, setInspect] = useState(false);
  const [hoverUrl, setHoverUrl] = useState(null);
  const [marked, setMarked] = useState(new Set());
  const [phase, setPhase] = useState("hunt");
  const [verdict, setVerdict] = useState(null);

  useEffect(() => { setInspect(false); setHoverUrl(null); setMarked(new Set()); setPhase("hunt"); setVerdict(null); }, [s.id]);

  const sus = useMemo(() => new Set(s.isPhishing ? s.flags.map((f) => f.sel) : []), [s]);
  const toggle = useCallback((sel) => setMarked((m) => { const n = new Set(m); n.has(sel) ? n.delete(sel) : n.add(sel); return n; }), []);
  const ctrl = { phase, marked, toggle, sus };

  const CIcon = CHANNEL_META[s.channel].icon;

  const submit = (v) => {
    if (phase === "reveal") return;
    setVerdict(v); setPhase("reveal");
    const verdictCorrect = (v === "phish") === s.isPhishing;
    const caught = [...sus].filter((x) => marked.has(x));
    const missed = [...sus].filter((x) => !marked.has(x));
    const fp = [...marked].filter((x) => !sus.has(x));
    onAnswer({ verdictCorrect, caught: caught.length, missed: missed.length, fp: fp.length, susCount: sus.size });
  };
  const verdictCorrect = verdict && (verdict === "phish") === s.isPhishing;
  const caughtSels = [...sus].filter((x) => marked.has(x));
  const missedSels = [...sus].filter((x) => !marked.has(x));
  const fpSels = [...marked].filter((x) => !sus.has(x));
  const flagBySel = (sel) => s.flags.find((f) => f.sel === sel);

  const showInspectBtn = s.channel === "email" || s.channel === "web" || s.channel === "qr";

  return (
    <div style={{ animation: "fadeUp .4s both" }}>
      {/* progress */}
      <div style={{ display: "flex", alignItems: "center", gap: 16, marginBottom: 20, flexWrap: "wrap" }}>
        <div style={{ display: "flex", gap: 6, flex: 1, minWidth: 150 }}>
          {Array.from({ length: total }).map((_, i) => <div key={i} style={{ flex: 1, height: 3, borderRadius: 2, background: i < index ? C.accent : i === index ? C.dim : C.line, transition: "background .3s" }} />)}
        </div>
        <div style={{ display: "flex", gap: 14, fontFamily: MONO, fontSize: 12 }}>
          <span style={{ color: C.dim2 }}>{String(index + 1).padStart(2, "0")}/{String(total).padStart(2, "0")}</span>
          <span style={{ color: C.accent, display: "flex", alignItems: "center", gap: 5 }}><Award size={13} /> {score}</span>
          {streak > 1 && <span style={{ color: C.amber, display: "flex", alignItems: "center", gap: 5 }}><Flame size={13} /> {streak}</span>}
        </div>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 9, marginBottom: 14, flexWrap: "wrap" }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 7, fontSize: 11.5, fontFamily: MONO, color: C.dim, background: C.panel, border: `1px solid ${C.line}`, padding: "5px 11px", borderRadius: 7, textTransform: "uppercase", letterSpacing: 0.8 }}>
          <CIcon size={13} /> {CHANNEL_META[s.channel].label}
        </span>
        <span style={{ fontSize: 11.5, fontFamily: MONO, color: C.dim2 }}>{label}</span>
      </div>

      {/* hunt instruction */}
      {phase === "hunt" && (
        <div style={{ display: "flex", alignItems: "center", gap: 10, padding: "10px 14px", borderRadius: 10, background: C.amberSoft, border: `1px solid ${C.amber}30`, marginBottom: 14 }}>
          <Crosshair size={16} color={C.amber} style={{ flexShrink: 0 }} />
          <span style={{ fontSize: 12.5, color: "#d8d3c4", lineHeight: 1.5 }}>
            Tap anything that looks suspicious to flag it{marked.size > 0 ? ` — ${marked.size} flagged` : ""}. Inspect first, then make your call below.
          </span>
        </div>
      )}

      {/* message */}
      <div style={{ background: C.panel, border: `1px solid ${C.line}`, borderRadius: 16, overflow: "hidden", boxShadow: "0 24px 50px -28px rgba(0,0,0,0.6)" }}>
        <div style={{ padding: "22px 22px 18px" }}>
          {s.channel === "email" && <EmailView s={s} ctrl={ctrl} inspect={inspect} onHover={setHoverUrl} />}
          {s.channel === "sms" && <SmsView s={s} ctrl={ctrl} onHover={setHoverUrl} />}
          {s.channel === "web" && <WebView s={s} ctrl={ctrl} inspect={inspect} />}
          {s.channel === "qr" && <QrView s={s} ctrl={ctrl} inspect={inspect} />}
          {s.channel === "calendar" && <CalendarView s={s} ctrl={ctrl} onHover={setHoverUrl} />}
          {s.channel === "voice" && <VoiceView s={s} ctrl={ctrl} />}
        </div>
        {s.channel !== "voice" && (
          <div style={{ borderTop: `1px solid ${C.line}`, background: C.bg2, padding: "9px 16px", fontFamily: MONO, fontSize: 11.5, color: hoverUrl ? C.amber : C.dim2, display: "flex", alignItems: "center", gap: 8, minHeight: 18, transition: "color .2s" }}>
            {hoverUrl ? <><Zap size={12} /> Actually goes to: {hoverUrl}</> : <><Eye size={12} /> Hover a link to preview its true destination</>}
          </div>
        )}
      </div>

      {showInspectBtn && (
        <button className="ghost" onClick={() => setInspect((v) => !v)} style={{ marginTop: 14, display: "inline-flex", alignItems: "center", gap: 8, background: "transparent", border: `1px solid ${C.line}`, color: C.dim, padding: "9px 14px", borderRadius: 9, fontSize: 12.5, cursor: "pointer" }}>
          {inspect ? <EyeOff size={14} /> : <Search size={14} />}
          {inspect ? "Hide technical details" : s.channel === "web" ? "Inspect address & certificate" : "Inspect headers (SPF / DKIM)"}
        </button>
      )}

      {phase === "hunt" ? (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12, marginTop: 20 }}>
          <button className="choice" onClick={() => submit("phish")} style={choiceStyle(C.danger)}><ShieldAlert size={18} /> Phishing attempt</button>
          <button className="choice" onClick={() => submit("safe")} style={choiceStyle(C.accent)}><ShieldCheck size={18} /> Legitimate</button>
        </div>
      ) : (
        <Reveal {...{ s, verdictCorrect, caughtSels, missedSels, fpSels, flagBySel, isLast: index + 1 === total, onNext }} />
      )}
    </div>
  );
}
const choiceStyle = (col) => ({ display: "flex", alignItems: "center", justifyContent: "center", gap: 10, background: C.panel, border: `1px solid ${C.line}`, color: C.text, padding: "16px 18px", borderRadius: 12, fontSize: 14.5, fontWeight: 600, cursor: "pointer", transition: "all .25s cubic-bezier(.16,1,.3,1)", "--hov": col });

function Reveal({ s, verdictCorrect, caughtSels, missedSels, fpSels, flagBySel, isLast, onNext }) {
  const col = verdictCorrect ? C.accent : C.danger;
  const totalSus = s.isPhishing ? s.flags.length : 0;
  return (
    <div style={{ marginTop: 20, animation: "fadeUp .4s both" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 13, padding: "16px 18px", borderRadius: 13, background: verdictCorrect ? C.accentSoft : C.dangerSoft, border: `1px solid ${col}40` }}>
        <div style={{ width: 40, height: 40, borderRadius: 10, flexShrink: 0, display: "grid", placeItems: "center", background: `${col}1f`, border: `1px solid ${col}44` }}>
          {verdictCorrect ? <CheckCircle2 size={22} color={col} /> : <XCircle size={22} color={col} />}
        </div>
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: 15, fontWeight: 700, color: col }}>{verdictCorrect ? "Correct" : "Not quite"} — this was {s.isPhishing ? "phishing" : "legitimate"}</div>
          <div style={{ fontSize: 12.5, color: C.dim, marginTop: 2 }}>
            {s.isPhishing ? <>Caught {caughtSels.length}/{totalSus} tells{fpSels.length ? ` · ${fpSels.length} false flag${fpSels.length > 1 ? "s" : ""}` : ""}</>
              : fpSels.length ? <>{fpSels.length} false flag{fpSels.length > 1 ? "s" : ""} — this message was safe</> : "Clean read — nothing here was a trap."}
          </div>
        </div>
      </div>

      <p style={{ fontSize: 14, color: "#c5c6ca", lineHeight: 1.7, margin: "18px 0 6px", maxWidth: "66ch" }}>{s.explain}</p>

      <div style={{ marginTop: 14, border: `1px solid ${C.line}`, borderRadius: 13, overflow: "hidden" }}>
        <div style={{ padding: "11px 16px", borderBottom: `1px solid ${C.line}`, background: C.bg2, fontSize: 11, fontFamily: MONO, textTransform: "uppercase", letterSpacing: 1, color: C.dim2 }}>
          {s.isPhishing ? "Breakdown" : "Why it checks out"}
        </div>
        <div>
          {s.isPhishing && [...caughtSels, ...missedSels].map((sel, i) => {
            const fl = flagBySel(sel); const caught = caughtSels.includes(sel);
            return (
              <Row key={"f" + i} top={i === 0} icon={caught ? <CheckCircle2 size={15} color={C.accent} /> : <AlertTriangle size={15} color={C.danger} />}
                title={fl.text} tag={caught ? "you caught this" : "you missed this"} tagCol={caught ? C.accent : C.danger} why={fl.why} />
            );
          })}
          {!s.isPhishing && s.flags.map((fl, i) => (
            <Row key={"g" + i} top={i === 0} icon={<CheckCircle2 size={15} color={C.accent} />} title={fl.text} why={fl.why} />
          ))}
          {fpSels.map((sel, i) => {
            const fl = flagBySel(sel);
            return (
              <Row key={"fp" + i} top={s.isPhishing ? false : i === 0 && s.flags.length === 0} icon={<XCircle size={15} color={C.dim2} />}
                title={fl ? fl.text : "You flagged this"} tag="false flag" tagCol={C.dim2}
                why={fl ? fl.why : "Nothing here was a tell — this element was fine. Over-flagging trains the wrong instinct; aim for the real signals."} />
            );
          })}
        </div>
      </div>

      <button className="next" onClick={onNext} style={{ marginTop: 20, display: "inline-flex", alignItems: "center", gap: 9, background: C.accent, color: "#04130c", border: "none", padding: "13px 22px", borderRadius: 11, fontSize: 14, fontWeight: 700, cursor: "pointer" }}>
        {isLast ? "See results" : "Next message"} <ChevronRight size={17} />
      </button>
    </div>
  );
}
function Row({ top, icon, title, tag, tagCol, why }) {
  return (
    <div style={{ display: "flex", gap: 12, padding: "13px 16px", borderTop: top ? "none" : `1px solid ${C.line}` }}>
      <div style={{ marginTop: 1, flexShrink: 0 }}>{icon}</div>
      <div>
        <div style={{ display: "flex", alignItems: "center", gap: 9, flexWrap: "wrap" }}>
          <span style={{ fontSize: 13.5, fontWeight: 600, color: C.text }}>{title}</span>
          {tag && <span style={{ fontSize: 10, fontFamily: MONO, color: tagCol, border: `1px solid ${tagCol}44`, padding: "1px 7px", borderRadius: 5, textTransform: "uppercase", letterSpacing: 0.5 }}>{tag}</span>}
        </div>
        <div style={{ fontSize: 13, color: C.dim, lineHeight: 1.6, marginTop: 3, maxWidth: "64ch" }}>{why}</div>
      </div>
    </div>
  );
}

/* ============================ LANDING ============================ */

function Landing({ onLevel, onGauntlet, mastery, counts }) {
  return (
    <div>
      <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: 40, alignItems: "center", marginBottom: 52 }} className="hero-grid">
        <div>
          <div style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 12, fontFamily: MONO, color: C.accent, background: C.accentSoft, border: `1px solid ${C.accent}33`, padding: "6px 12px", borderRadius: 100, marginBottom: 22, letterSpacing: 0.5 }}>
            <Shield size={13} /> SECURITY AWARENESS TRAINER
          </div>
          <h1 style={{ fontSize: 46, lineHeight: 1.04, letterSpacing: -1.4, fontWeight: 700, color: C.text, margin: "0 0 18px" }} className="hero-h1">
            Hunt the <span style={{ color: C.accent }}>tells</span><br />before they catch you.
          </h1>
          <p style={{ fontSize: 15.5, color: C.dim, lineHeight: 1.65, maxWidth: "52ch", margin: 0 }}>
            Don't just read about phishing — find it. Tap the suspicious parts of each message, check headers and link destinations, then call it. You're scored on what you catch, what you miss, and what you wrongly flag.
          </p>
          <div style={{ display: "flex", gap: 22, marginTop: 26, flexWrap: "wrap" }}>
            {[[String(SCENARIOS.length), "scenarios"], ["6", "attack channels"], ["0", "data stored"]].map(([v, l]) => (
              <div key={l}><div style={{ fontFamily: MONO, fontSize: 24, fontWeight: 600, color: C.text }}>{v}</div><div style={{ fontSize: 12, color: C.dim2 }}>{l}</div></div>
            ))}
          </div>
        </div>
        <div className="hero-aside" style={{ background: "linear-gradient(160deg, rgba(255,255,255,0.04), rgba(255,255,255,0.01))", border: `1px solid ${C.lineHi}`, borderRadius: 18, padding: 20, boxShadow: "inset 0 1px 0 rgba(255,255,255,0.08), 0 30px 60px -30px rgba(0,0,0,0.7)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 9, marginBottom: 14, fontFamily: MONO, fontSize: 11.5, color: C.dim2 }}><Mail size={13} /> from: alert@regions-bank.<span style={{ color: C.danger }}>security-verify.com</span></div>
          <div style={{ fontSize: 13.5, color: C.text, fontWeight: 600, marginBottom: 8 }}>Account LIMITED — verify in 24h</div>
          <div style={{ fontSize: 12.5, color: C.dim, lineHeight: 1.6, marginBottom: 14 }}>Confirm your identity immediately or your account will be permanently closed…</div>
          <div style={{ display: "inline-flex", alignItems: "center", gap: 7, fontFamily: MONO, fontSize: 11, color: C.amber, background: C.amberSoft, border: `1px solid ${C.amber}40`, padding: "6px 10px", borderRadius: 7 }}><Crosshair size={12} /> 4 tells hidden in this one</div>
        </div>
      </div>

      <div style={{ fontSize: 12, fontFamily: MONO, color: C.dim2, textTransform: "uppercase", letterSpacing: 1.5, marginBottom: 16 }}>Choose a tier</div>
      <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        {LEVELS.map((lv) => {
          const Icon = lv.icon; const m = mastery[lv.n];
          return (
            <button key={lv.n} className="lvl" onClick={() => onLevel(lv.n)} style={{ display: "grid", gridTemplateColumns: "auto 1fr auto", gap: 18, alignItems: "center", textAlign: "left", background: C.panel, border: `1px solid ${C.line}`, borderRadius: 14, padding: "20px 22px", cursor: "pointer", width: "100%", transition: "all .3s cubic-bezier(.16,1,.3,1)" }}>
              <div style={{ width: 48, height: 48, borderRadius: 12, background: C.bg2, border: `1px solid ${C.lineHi}`, display: "grid", placeItems: "center", flexShrink: 0 }}><Icon size={22} color={C.accent} /></div>
              <div>
                <div style={{ display: "flex", alignItems: "baseline", gap: 10, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 17, fontWeight: 600, color: C.text }}>{lv.name}</span>
                  <span style={{ fontSize: 11.5, fontFamily: MONO, color: C.accent }}>{lv.tag}</span>
                  {m && <span style={{ fontSize: 10.5, fontFamily: MONO, color: C.dim2 }}>best {m.verdict}/{m.total}</span>}
                </div>
                <div style={{ fontSize: 13, color: C.dim, lineHeight: 1.55, marginTop: 4, maxWidth: "60ch" }}>{lv.desc}</div>
              </div>
              <div className="lvl-arrow" style={{ display: "flex", alignItems: "center", gap: 10, color: C.dim2, flexShrink: 0 }}>
                <span style={{ fontFamily: MONO, fontSize: 12 }}>{counts[lv.n]}</span><ChevronRight size={20} />
              </div>
            </button>
          );
        })}
        {/* Gauntlet */}
        <button className="lvl gauntlet" onClick={onGauntlet} style={{ display: "grid", gridTemplateColumns: "auto 1fr auto", gap: 18, alignItems: "center", textAlign: "left", background: `linear-gradient(120deg, ${C.panel}, ${C.bg2})`, border: `1px solid ${C.accent}33`, borderRadius: 14, padding: "20px 22px", cursor: "pointer", width: "100%", transition: "all .3s cubic-bezier(.16,1,.3,1)" }}>
          <div style={{ width: 48, height: 48, borderRadius: 12, background: C.accentSoft, border: `1px solid ${C.accent}44`, display: "grid", placeItems: "center", flexShrink: 0 }}><Crosshair size={22} color={C.accent} /></div>
          <div>
            <div style={{ display: "flex", alignItems: "baseline", gap: 10, flexWrap: "wrap" }}>
              <span style={{ fontSize: 17, fontWeight: 600, color: C.text }}>The Gauntlet</span>
              <span style={{ fontSize: 11.5, fontFamily: MONO, color: C.accent }}>mixed exam</span>
              {mastery.gauntlet && <span style={{ fontSize: 10.5, fontFamily: MONO, color: C.dim2 }}>best {mastery.gauntlet.verdict}/{mastery.gauntlet.total}</span>}
            </div>
            <div style={{ fontSize: 13, color: C.dim, lineHeight: 1.55, marginTop: 4, maxWidth: "60ch" }}>10 random scenarios from every tier and channel, shuffled. No warm-up. Find out how sharp you really are.</div>
          </div>
          <div className="lvl-arrow" style={{ display: "flex", alignItems: "center", gap: 10, color: C.dim2, flexShrink: 0 }}><span style={{ fontFamily: MONO, fontSize: 12 }}>10</span><ChevronRight size={20} /></div>
        </button>
      </div>

      <p style={{ fontSize: 12, color: C.dim2, marginTop: 28, lineHeight: 1.6, maxWidth: "70ch" }}>
        Every message is a harmless simulation. Links are disabled, nothing is transmitted, and no results are saved. The goal is pattern recognition you can carry to a real inbox.
      </p>
    </div>
  );
}

/* ============================ RESULTS ============================ */

function Results({ title, levelN, isGauntlet, correct, total, caughtSum, susSum, fpSum, onReplay, onNext, onHome, nextLevel }) {
  const pct = Math.round((correct / total) * 100);
  const detect = susSum > 0 ? Math.round((caughtSum / susSum) * 100) : null;
  const band = pct >= 90 ? { t: "Sharp eye", c: C.accent, m: "You're catching the subtle ones. Keep this instinct warm — attackers iterate constantly." }
    : pct >= 60 ? { t: "Solid instincts", c: C.amber, m: "A good foundation. Replay the misses and watch how the domain and headers gave them away." }
    : { t: "Worth a rematch", c: C.danger, m: "No shame — these are built to fool people. Go slow, inspect every message, and flag the tells yourself." };
  return (
    <div style={{ animation: "fadeUp .4s both", maxWidth: 640, margin: "0 auto" }}>
      <div style={{ textAlign: "center", marginBottom: 28 }}>
        <div style={{ width: 60, height: 60, borderRadius: 16, margin: "0 auto 18px", background: `${band.c}1a`, border: `1px solid ${band.c}44`, display: "grid", placeItems: "center" }}>
          {isGauntlet ? <Crosshair size={28} color={band.c} /> : <ShieldCheck size={28} color={band.c} />}
        </div>
        <div style={{ fontSize: 12, fontFamily: MONO, color: C.dim2, letterSpacing: 1.5, textTransform: "uppercase" }}>{title} complete</div>
        <h2 style={{ fontSize: 32, fontWeight: 700, color: C.text, margin: "8px 0 0", letterSpacing: -0.8 }}>{band.t}</h2>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: detect !== null ? "1fr 1fr" : "1fr", gap: 12, marginBottom: 16 }}>
        <Stat label="Verdicts correct" value={`${correct}`} sub={`/ ${total}`} pct={pct} col={band.c} />
        {detect !== null && <Stat label="Tells caught" value={`${detect}%`} sub={`${caughtSum}/${susSum}${fpSum ? ` · ${fpSum} false` : ""}`} pct={detect} col={C.accent} />}
      </div>

      <p style={{ fontSize: 13.5, color: C.dim, lineHeight: 1.65, margin: "0 0 22px", textAlign: "center" }}>{band.m}</p>

      <div style={{ background: C.panel, border: `1px solid ${C.line}`, borderRadius: 16, padding: "20px 22px", marginBottom: 24 }}>
        <div style={{ fontSize: 11, fontFamily: MONO, color: C.dim2, textTransform: "uppercase", letterSpacing: 1, marginBottom: 14 }}>Carry these to your real inbox</div>
        {[
          "Read domains right-to-left — the true owner is the last two labels before the first slash.",
          "Hover before you click. Link text is decoration; only the destination is real.",
          "A padlock and 'SPF pass' mean encrypted and authenticated — not safe. Check WHICH domain.",
          "QR codes, calendar invites, and phone calls are phishing channels too. Verify on one you start.",
        ].map((t, i) => (
          <div key={i} style={{ display: "flex", gap: 11, padding: "9px 0", borderTop: i ? `1px solid ${C.line}` : "none" }}>
            <CheckCircle2 size={16} color={C.accent} style={{ flexShrink: 0, marginTop: 1 }} />
            <span style={{ fontSize: 13.5, color: "#c9cace", lineHeight: 1.55 }}>{t}</span>
          </div>
        ))}
      </div>

      <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
        {nextLevel && <button className="next" onClick={onNext} style={primaryBtn}>Try {LEVELS[nextLevel - 1].name} <ChevronRight size={17} /></button>}
        <button className="ghost" onClick={onReplay} style={ghostBtn}><RotateCcw size={15} /> Replay</button>
        <button className="ghost" onClick={onHome} style={ghostBtn}><ArrowLeft size={15} /> All tiers</button>
      </div>
    </div>
  );
}
function Stat({ label, value, sub, pct, col }) {
  return (
    <div style={{ background: C.panel, border: `1px solid ${C.line}`, borderRadius: 16, padding: 20 }}>
      <div style={{ fontSize: 12.5, color: C.dim }}>{label}</div>
      <div style={{ display: "flex", alignItems: "baseline", gap: 6, margin: "6px 0 12px" }}>
        <span style={{ fontFamily: MONO, fontSize: 28, fontWeight: 700, color: col }}>{value}</span>
        <span style={{ fontFamily: MONO, fontSize: 13, color: C.dim2 }}>{sub}</span>
      </div>
      <div style={{ height: 6, borderRadius: 3, background: C.bg2, overflow: "hidden" }}>
        <div style={{ height: "100%", width: `${pct}%`, background: col, borderRadius: 3, transition: "width 1s cubic-bezier(.16,1,.3,1)" }} />
      </div>
    </div>
  );
}
const primaryBtn = { display: "inline-flex", alignItems: "center", gap: 9, background: C.accent, color: "#04130c", border: "none", padding: "13px 22px", borderRadius: 11, fontSize: 14, fontWeight: 700, cursor: "pointer" };
const ghostBtn = { display: "inline-flex", alignItems: "center", gap: 8, background: "transparent", color: C.dim, border: `1px solid ${C.line}`, padding: "13px 18px", borderRadius: 11, fontSize: 13.5, fontWeight: 600, cursor: "pointer" };

/* ============================ ROOT ============================ */

export default function App() {
  const [screen, setScreen] = useState("landing");
  const [mode, setMode] = useState("level"); // 'level' | 'gauntlet'
  const [level, setLevel] = useState(1);
  const [deck, setDeck] = useState([]);
  const [idx, setIdx] = useState(0);
  const [score, setScore] = useState(0);
  const [streak, setStreak] = useState(0);
  const [stats, setStats] = useState({ right: 0, caught: 0, sus: 0, fp: 0 });
  const [mastery, setMastery] = useState({});

  const counts = useMemo(() => { const c = {}; LEVELS.forEach((l) => { c[l.n] = SCENARIOS.filter((s) => s.level === l.n).length; }); return c; }, []);

  const begin = (newDeck, m, lv) => {
    setDeck(newDeck); setMode(m); setLevel(lv); setIdx(0); setScore(0); setStreak(0);
    setStats({ right: 0, caught: 0, sus: 0, fp: 0 }); setScreen("play");
  };
  const startLevel = (lv) => begin(SCENARIOS.filter((s) => s.level === lv), "level", lv);
  const startGauntlet = () => begin(shuffle(SCENARIOS).slice(0, 10), "gauntlet", 0);

  const answer = useCallback(({ verdictCorrect, caught, missed, fp, susCount }) => {
    setStats((st) => ({ right: st.right + (verdictCorrect ? 1 : 0), caught: st.caught + caught, sus: st.sus + susCount, fp: st.fp + fp }));
    if (verdictCorrect) {
      setStreak((s) => { const ns = s + 1; setScore((sc) => Math.max(0, sc + 120 + caught * 40 - fp * 20 + ns * 15)); return ns; });
    } else { setStreak(0); setScore((sc) => Math.max(0, sc + caught * 40 - fp * 20)); }
  }, []);

  const next = () => {
    if (idx + 1 < deck.length) { setIdx((i) => i + 1); return; }
    const key = mode === "gauntlet" ? "gauntlet" : level;
    setMastery((m) => {
      const prev = m[key];
      const cur = { verdict: stats.right, total: deck.length };
      return (!prev || cur.verdict > prev.verdict) ? { ...m, [key]: cur } : m;
    });
    setScreen("results");
  };

  const nextLevel = mode === "level" && level < 3 ? level + 1 : null;
  const title = mode === "gauntlet" ? "The Gauntlet" : LEVELS[level - 1]?.name;
  const cur = deck[idx];
  const stageLabel = mode === "gauntlet" ? `Tier ${cur?.level} · spotted in the wild` : "Inspect before you decide";

  return (
    <div style={{ minHeight: "100dvh", background: C.bg, fontFamily: SANS, color: C.text, position: "relative" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Sora:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
        * { box-sizing: border-box; }
        ::selection { background: ${C.accentSoft}; }
        @keyframes fadeUp { from { opacity:0; transform: translateY(10px);} to {opacity:1; transform:none;} }
        @keyframes glowPulse { 0%,100%{opacity:.5;} 50%{opacity:.85;} }
        button { font-family: ${SANS}; }
        .lvl:hover { border-color: ${C.lineHi}; transform: translateY(-2px); background: ${C.panelHi}; }
        .lvl:hover .lvl-arrow { color: ${C.accent}; }
        .lvl:active, .choice:active, .next:active { transform: translateY(0) scale(.99); }
        .gauntlet:hover { border-color: ${C.accent}66 !important; box-shadow: 0 0 0 1px ${C.accent}22; }
        .choice:hover { border-color: var(--hov); background: ${C.panelHi}; transform: translateY(-2px); }
        .next:hover { transform: translateY(-2px); box-shadow: 0 12px 28px -10px ${C.accentDeep}aa; }
        .ghost:hover { border-color: ${C.lineHi}; color: ${C.text}; }
        .huntzone:hover { box-shadow: 0 0 0 1px ${C.lineHi}, 0 0 0 4px rgba(255,255,255,0.04) !important; background: rgba(255,255,255,0.03) !important; }
        .lvl, .choice, .next, .ghost, .huntzone { -webkit-tap-highlight-color: transparent; }
        @media (max-width: 760px) {
          .hero-grid { grid-template-columns: 1fr !important; gap: 26px !important; }
          .hero-h1 { font-size: 33px !important; }
          .hero-aside { order: -1; }
        }
      `}</style>

      <div style={{ position: "fixed", inset: 0, pointerEvents: "none", opacity: 0.5, background: `radial-gradient(620px 320px at 78% -8%, ${C.accentSoft}, transparent 70%)`, animation: "glowPulse 7s ease-in-out infinite" }} />

      <header style={{ position: "sticky", top: 0, zIndex: 20, backdropFilter: "blur(12px)", background: "rgba(11,12,14,0.72)", borderBottom: `1px solid ${C.line}` }}>
        <div style={{ maxWidth: 940, margin: "0 auto", padding: "14px 24px", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <button onClick={() => setScreen("landing")} style={{ display: "flex", alignItems: "center", gap: 10, background: "none", border: "none", cursor: "pointer", padding: 0 }}>
            <div style={{ width: 30, height: 30, borderRadius: 8, background: C.accentSoft, border: `1px solid ${C.accent}44`, display: "grid", placeItems: "center" }}><Shield size={16} color={C.accent} /></div>
            <span style={{ fontSize: 15, fontWeight: 700, letterSpacing: -0.3, color: C.text }}>PhishGuard</span>
          </button>
          <div style={{ fontSize: 11.5, fontFamily: MONO, color: C.dim2 }}>{screen === "play" ? `${title} · ${idx + 1}/${deck.length}` : "recognition trainer"}</div>
        </div>
      </header>

      <main style={{ maxWidth: 940, margin: "0 auto", padding: "44px 24px 80px", position: "relative", zIndex: 1 }}>
        {screen === "landing" && <Landing onLevel={startLevel} onGauntlet={startGauntlet} mastery={mastery} counts={counts} />}
        {screen === "play" && cur && (
          <Stage key={cur.id} s={cur} index={idx} total={deck.length} score={score} streak={streak} label={stageLabel} onAnswer={answer} onNext={next} />
        )}
        {screen === "results" && (
          <Results
            title={title} levelN={level} isGauntlet={mode === "gauntlet"}
            correct={stats.right} total={deck.length} caughtSum={stats.caught} susSum={stats.sus} fpSum={stats.fp}
            nextLevel={nextLevel}
            onReplay={() => (mode === "gauntlet" ? startGauntlet() : startLevel(level))}
            onNext={() => nextLevel && startLevel(nextLevel)}
            onHome={() => setScreen("landing")}
          />
        )}
      </main>
    </div>
  );
}
