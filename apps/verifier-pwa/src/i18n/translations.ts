export type Lang = "en" | "hi" | "mr";

export interface Translations {
  // Utility strip & header
  demoBanner: string;
  skipToMain: string;
  contrastLabel: string;
  textSizeAria: string;
  decreaseText: string;
  defaultText: string;
  increaseText: string;
  languageAria: string;
  brandTitle: string;
  brandSubtitle: string;
  tabVerify: string;
  tabManage: string;
  tabAudit: string;
  statusConnected: string;
  statusDegraded: string;
  statusOffline: string;
  footerAboutLimits: string;
  footerNote: string;

  // Verify hero
  heroTitle: string;
  heroSubtitle: string;
  dropzoneTitle: string;
  dropzoneHintPrefix: string;
  dropzoneHintSuffix: string;
  chooseFileBtn: string;
  fileSizeError: string;
  trySample: string;
  sampleValid: string;
  sampleTampered: string;
  sampleMissing: string;
  sampleWitnesses: string;
  simulateStale: string;
  advancedToggle: string;
  showLabel: string;
  hideLabel: string;
  pasteJsonLabel: string;
  trustKeysetLabel: string;
  keysetLive: string;
  keysetGolden: string;
  verifyOfflineBtn: string;
  verifyingBtn: string;
  clearBtn: string;
  testKeysetWarning: string;

  // Hero walkthrough
  walkthroughTitle: string;
  walkthroughPause: string;
  walkthroughPlay: string;
  walkthroughNext: string;
  walkthroughBeats: { title: string; caption: string }[];

  // Result card
  verdictValid: string;
  verdictStale: string;
  verdictInvalid: string;
  reasonAltered: string;
  reasonQuorum: string;
  reasonMissing: string;
  reasonUntrustedKey: string;
  reasonGeneric: string;
  invalidExplanation: string;
  checksCompleted: string;
  timingOnTime: string;
  timingLate: string;
  timingBackfill: string;
  badgeStale: string;
  badgeSuspect: string;
  badgeDisputeOpen: string;
  factIssuer: string;
  factDecisionDate: string;
  factLoggedDate: string;
  factCheckpointAge: string;
  factTrackingStart: string;
  factWitnessApprovals: string;
  ageHoursUnit: string;
  witnessCountFmt: (count: number) => string;
  mandatoryOfflineWording: (dateUtc: string) => string;
  technicalProofDetails: string;

  // Online refresh panel
  refreshTitle: string;
  refreshSubtitle: string;
  refreshBtn: string;
  refreshChecking: string;
  refreshOfflineHint: string;
  refreshLatestStatus: string;
  refreshDisputePrefix: string;
  refreshRtiOverdue: string;
  refreshRtiLate: string;
  refreshTreeSize: string;
  refreshOpenDisputes: string;
  refreshNotFound: string;

  // Trust strip
  trustNoPiiTitle: string;
  trustNoPiiBody: string;
  trustOfflineTitle: string;
  trustOfflineBody: string;
  trustHistoryTitle: string;
  trustHistoryBody: string;

  // Diagrams & Oversight section
  diagram1Heading: string;
  diagram1Sub: string;
  diagram1CardTitle: string;
  diagram1SimpleSub: string;
  diagram1TechSub: string;
  simpleView: string;
  technicalView: string;
  ifAnyCheckFails: string;
  flowSteps: {
    simpleTitle: string;
    simpleDetail: string;
    techTitle: string;
    techDetail: string;
  }[];
  flowVerifiedSimple: string;
  flowVerifiedSimpleSub: string;
  flowInvalidSimple: string;
  flowInvalidSimpleSub: string;

  oversightHeading: string;
  oversightSub: string;
  pillar1Title: string;
  pillar1Body: string;
  pillar2Title: string;
  pillar2Body: string;
  pillar3Title: string;
  pillar3Body: string;

  boundaryCardTitle: string;
  boundarySimpleSub: string;
  boundaryTechSub: string;
  boundaryDeptTitle: string;
  boundaryDeptSimple: string;
  boundaryDeptTags: [string, string, string];
  boundaryLink1Simple: string;
  boundaryLogTitle: string;
  boundaryLogSimple: string;
  boundaryLogBadgeSimple: string;
  boundaryLink2Simple: string;
  boundaryWitnessTitle: string;
  boundaryWitnessSimple: string;
  boundaryAuditorTitle: string;
  boundaryAuditorSimple: string;

  // Scenarios
  scenariosHeading: string;
  scenariosSub: string;
  readHonestLimits: string;
  openScenario: string;
  scenarioRevTitle: string;
  scenarioRevBody: string;
  scenarioRtiTitle: string;
  scenarioRtiBody: string;
  scenarioLandTitle: string;
  scenarioLandBody: string;

  // Issue & Manage tab
  manageTitle: string;
  manageSubtitle: string;
  serviceHealth: string;
  serviceHealthNotChecked: string;
  serviceHealthReadyCount: (ready: number) => string;
  checkServiceHealth: string;
  checkingServiceHealth: string;
  serviceHealthHint: string;
  serviceOfflineWarn: string;
  svcCoreLog: string;
  svcRevenue: string;
  svcRti: string;
  svcLand: string;
  issueSectionTitle: string;
  issueSectionSub: string;
  newCertHeading: string;
  labelRecordType: string;
  optIncome: string;
  optDomicile: string;
  optCaste: string;
  labelTiming: string;
  optNormal: string;
  optLate: string;
  optBackfill: string;
  labelInboxHandle: string;
  labelSynthBand: string;
  btnIssueCert: string;
  btnOpenInbox: string;
  issuedSuccessToggle: string;
  disputeHeading: string;
  labelRecordRef: string;
  labelTargetEvent: string;
  labelReasonCode: string;
  btnSubmitDispute: string;
  reasonFactual: string;
  reasonUnauthorized: string;
  disputeReasonAltered: string;
  disputeReasonMissing: string;
  reasonDuplicate: string;
  reasonProcedural: string;
  inboxHeading: (handle: string, count: number) => string;
  inboxEmpty: string;
  rtiOverviewTitle: string;
  rtiOverviewBody: string;
  rtiOverviewStrong: string;
  landOverviewTitle: string;
  landOverviewBody: string;
  landTagChain: string;
  landTagConflict: string;
  lookupTitle: string;
  lookupSub: string;
  btnGetHistory: string;
  btnGetLogProof: string;
  btnGetProofFile: string;
  rawJsonToggle: string;

  // Audit tab
  auditTitle: string;
  auditSubtitle: string;
  auditSubtitleUnavailable: string;
  auditRefreshBtn: string;
  auditRefreshingBtn: string;
  rmTitle: string;
  rmSub: string;
  lmTitle: string;
  lmSub: string;
  monitorNotLoaded: string;
  monitorNotLoadedHint: string;
  monitorUnavailableBadge: string;
  monitorHealthyBadge: string;
  monitorAlertsBadge: (count: number) => string;
  monitorHealthyNote: string;
  technicalInfo: string;
  whatMonitorsWatchFor: string;
  alertLabels: Record<string, string>;

  // About & Limits modal
  aboutTitle: string;
  aboutSub: string;
  aboutCloseAria: string;
  aboutWhatChecksTitle: string;
  aboutWhatChecksBody: string;
  aboutNonGuaranteesTitle: string;
  aboutLimits: { title: string; body: string }[];
  aboutPrototypeNotice: string;
  aboutRefFootnote: string;

  // Upgraded navbar, bento grid, and workflow UX
  navMenuToggle: string;
  navQuickVerify: string;
  navSubVerify: string;
  navSubManage: string;
  navSubAudit: string;
  noFileYetPrefix: string;
  noFileYetLink: string;
  bentoBadgeOffline: string;
  bentoStatZeroCalls: string;
  bentoStatWitness: string;
  bentoStatMaxFile: string;
  bentoNoPiiOff: string;
  bentoNoPiiOn: string;
  bentoRtiTitle: string;
  bentoRtiBody: string;
  bentoLangTitle: string;
  bentoLangBody: string;
  step1Issue: string;
  step2Proof: string;
  step3Verify: string;
  filterAll: string;
  filterLookup: string;
  btnCopyProof: string;
  copiedLabel: string;
  btnVerifyNow: string;
  auditSummaryStatus: string;
  auditSummaryAlerts: string;
  auditSummaryOnline: string;
  auditOnlineCountFmt: (online: number) => string;
  auditStatusAttention: string;
  auditStatusHealthy: string;

  // Phase 3: Document title, role switcher, localized aria-labels
  docTitle: string;
  roleCitizen: string;
  roleOfficer: string;
  roleAuditor: string;
  ariaRoleSwitcher: string;
  ariaStatusConnected: string;
  ariaStatusDegraded: string;
  ariaStatusOffline: string;
  ariaUploadBundle: string;
  ariaAttachDoc: string;
  ariaWalkthroughNext: string;
  ariaWalkthroughPause: string;
  ariaWalkthroughPlay: string;
  ariaWalkthroughSteps: string;
  ariaWalkthroughStep: (idx: number, title: string) => string;
  ariaJudgeWalkthrough: string;
  ariaCloseWalkthrough: string;
  ariaAttackLab: string;
}

const EN: Translations = {
  demoBanner: "SYNTHETIC DEMO ONLY — DO NOT SUBMIT REAL PII",
  skipToMain: "Skip to main content",
  contrastLabel: "Contrast",
  textSizeAria: "Text size",
  decreaseText: "Decrease text size",
  defaultText: "Default text size",
  increaseText: "Increase text size",
  languageAria: "Language",
  brandTitle: "Bharat Trust Log",
  brandSubtitle: "Public Record Proof",
  tabVerify: "Verify",
  tabManage: "Issue & Manage",
  tabAudit: "Audit Ledger",
  statusConnected: "Connected",
  statusDegraded: "Degraded",
  statusOffline: "Offline",
  footerAboutLimits: "About & Limits",
  footerNote: "Synthetic prototype — not an official government portal",

  heroTitle: "Verify a Government Record",
  heroSubtitle:
    "Check whether a certificate, RTI record, or land entry matches the public log—online or offline, with no login.",
  dropzoneTitle: "Drop certificate proof bundle here",
  dropzoneHintPrefix: "Accepts",
  dropzoneHintSuffix: "files up to 64 KB · Checked locally in your browser",
  chooseFileBtn: "Choose Proof File",
  fileSizeError: "File exceeds the 64 KB safety limit.",
  trySample: "Try a sample:",
  sampleValid: "Valid Certificate",
  sampleTampered: "Tampered",
  sampleMissing: "Missing Proof",
  sampleWitnesses: "Insufficient Witnesses",
  simulateStale: "Simulate stale checkpoint (>24h)",
  advancedToggle: "Advanced: Paste JSON or Switch Keys",
  showLabel: "Show ▼",
  hideLabel: "Hide ▲",
  pasteJsonLabel: "Paste Proof Bundle JSON",
  trustKeysetLabel: "Trust Keyset:",
  keysetLive: "Default Trust Keys",
  keysetGolden: "Golden Vector Test Keyset",
  verifyOfflineBtn: "Verify Bundle Offline",
  verifyingBtn: "Verifying locally…",
  clearBtn: "Clear",
  testKeysetWarning: "Test Vector Keyset — Not Live Trust Anchor",

  walkthroughTitle: "How It Works",
  walkthroughPause: "Pause",
  walkthroughPlay: "Play",
  walkthroughNext: "Next Step",
  walkthroughBeats: [
    {
      title: "1. Department issues & seals",
      caption: "Dual-signed record receives a private fingerprint seal.",
    },
    {
      title: "2. Logged & witnessed publicly",
      caption: "Append-only entry is checked by independent witnesses.",
    },
    {
      title: "3. Verify anywhere, even offline",
      caption: "Drop the proof file in your browser with no internet needed.",
    },
    {
      title: "4. Alterations fail instantly",
      caption: "A single changed character fails verification immediately.",
    },
  ],

  verdictValid: "Verified (as of saved date)",
  verdictStale: "Verified — Outdated Checkpoint (>24h)",
  verdictInvalid: "Not Verified — Missing or Invalid Proof",
  reasonAltered: "Signature invalid or record altered",
  reasonQuorum: "Not enough independent witness approvals",
  reasonMissing: "Entry missing from public log",
  reasonUntrustedKey: "Signer key is not trusted",
  reasonGeneric: "Verification check failed",
  invalidExplanation:
    "This proof file did not pass offline cryptographic checks. Without a complete, witnessed proof signed by trusted keys, the verifier never reports a match.",
  checksCompleted: "Checks Completed Offline",
  timingOnTime: "On Time",
  timingLate: "Late",
  timingBackfill: "Backfill",
  badgeStale: "Stale Checkpoint (>24h)",
  badgeSuspect: "Suspect Window",
  badgeDisputeOpen: "Dispute Open",
  factIssuer: "Issuer",
  factDecisionDate: "Decision Date",
  factLoggedDate: "Logged Date",
  factCheckpointAge: "Checkpoint Age",
  factTrackingStart: "Tracking Start Date",
  factWitnessApprovals: "Witness Approvals",
  ageHoursUnit: "h old",
  witnessCountFmt: (count) => `${count} of 3 verified`,
  mandatoryOfflineWording: (dateUtc) =>
    `This record matches an entry in the log as of the saved checkpoint, dated ${dateUtc}. Offline, it cannot show later corrections or revocations, or that others saw the same log.`,
  technicalProofDetails: "Technical Proof Details",

  refreshTitle: "Check for Later Changes",
  refreshSubtitle: "Optional and manual only. Never called during offline verification.",
  refreshBtn: "Check Latest Status Online",
  refreshChecking: "Checking…",
  refreshOfflineHint: "Your browser is offline. Online status checks are available once reconnected.",
  refreshLatestStatus: "Latest Status:",
  refreshDisputePrefix: "Dispute:",
  refreshRtiOverdue: "RTI reply past 30 days",
  refreshRtiLate: "Late RTI reply (>30 days)",
  refreshTreeSize: "Tree size:",
  refreshOpenDisputes: "Open Citizen Disputes",
  refreshNotFound: "This record reference was not found on the connected public log.",

  trustNoPiiTitle: "No personal data logged",
  trustNoPiiBody: "Only sealed fingerprints enter the public log; names and documents stay off-log.",
  trustOfflineTitle: "Works without internet",
  trustOfflineBody: "Signatures, inclusion proofs, and witness checks run directly inside your browser.",
  trustHistoryTitle: "Every correction stays visible",
  trustHistoryBody: "Updates append a linked version rather than erasing earlier log entries.",

  diagram1Heading: "How a Proof File Is Checked",
  diagram1Sub: "Switch between plain language and technical primitives anytime.",
  diagram1CardTitle: "How Verification Works",
  diagram1SimpleSub: "Every check runs on your device before showing a result.",
  diagram1TechSub: "Protocol primitives executed locally with zero outbound requests.",
  simpleView: "Simple View",
  technicalView: "Technical View",
  ifAnyCheckFails: "If any check fails",
  flowSteps: [
    {
      simpleTitle: "Certificate File",
      simpleDetail: "Opened locally in your browser",
      techTitle: "W3C VC 2.0 Bundle",
      techDetail: "eddsa-jcs-2022 + strict JSON",
    },
    {
      simpleTitle: "Check Fingerprint",
      simpleDetail: "Confirms record matches its seal",
      techTitle: "Commitment Digest",
      techDetail: 'SHA-256("BTL:v1" || N || SHA-256(D))',
    },
    {
      simpleTitle: "Check Officer Signatures",
      simpleDetail: "Verifies trusted department keys",
      techTitle: "Envelope Signatures",
      techDetail: "RFC 8785 JCS + Ed25519",
    },
    {
      simpleTitle: "Check Public Log Entry",
      simpleDetail: "Confirms entry & 2 of 3 witnesses",
      techTitle: "Log & Witness Quorum",
      techDetail: "RFC 9162 + C2SP v1.1.0 (>=2/3)",
    },
  ],
  flowVerifiedSimple: "Verified",
  flowVerifiedSimpleSub: "As of saved date",
  flowInvalidSimple: "Not Verified",
  flowInvalidSimpleSub: "Missing or altered",

  oversightHeading: "How Independent Oversight Works",
  oversightSub: "Separate roles check record integrity and log consistency so silent edits stand out.",
  pillar1Title: "Department Records",
  pillar1Body:
    "Issuing offices keep citizen records privately and publish only sealed fingerprints signed by two authorized officers.",
  pillar2Title: "Independent Witnesses",
  pillar2Body:
    "At least two of three witnesses verify the log only grew forward before co-signing a checkpoint timestamp.",
  pillar3Title: "Visible Corrections",
  pillar3Body:
    "Amendments, revocations, and citizen disputes link back to earlier entries instead of replacing them quietly.",

  boundaryCardTitle: "Trust Boundaries & Oversight",
  boundarySimpleSub: "No single service both issues records and validates its own log history.",
  boundaryTechSub:
    "Separation across TB-1, TB-2, TB-3, and TB-4 (simulated across local processes in this demo).",
  boundaryDeptTitle: "Issuing Departments",
  boundaryDeptSimple:
    "Create certificates, RTI updates, and land entries. Keep personal details inside their own systems.",
  boundaryDeptTags: ["Revenue", "RTI", "Land"],
  boundaryLink1Simple: "Sealed fingerprint only",
  boundaryLogTitle: "Public Append-Only Log",
  boundaryLogSimple:
    "Records fingerprints in chronological order so past entries stay visible alongside corrections.",
  boundaryLogBadgeSimple: "Zero personal data stored",
  boundaryLink2Simple: "Signed checkpoints",
  boundaryWitnessTitle: "Independent Witnesses (2 of 3)",
  boundaryWitnessSimple: "Check the log only grew forward before co-signing each snapshot.",
  boundaryAuditorTitle: "Independent Auditors",
  boundaryAuditorSimple:
    "Watch for edited/deleted records, overdue deadlines, and conflicting log versions.",

  scenariosHeading: "Explore Demo Scenarios",
  scenariosSub: "Workflow-inspired synthetic demos — click any card to open it in Issue & Manage.",
  readHonestLimits: "Read Honest Limits",
  openScenario: "Open scenario",
  scenarioRevTitle: "Revenue Certificates",
  scenarioRevBody: "Income, Domicile & Caste — linked corrections & revocations.",
  scenarioRtiTitle: "RTI Records",
  scenarioRtiBody: "30-day deadline & missing-reply checks, zero reply text logged.",
  scenarioLandTitle: "Land Mutations",
  scenarioLandBody: "Multi-office hand-off chain & duplicate-parcel detection.",

  manageTitle: "Issue & Manage",
  manageSubtitle:
    "Workflow-inspired synthetic department demos. Issue records, check the Alert Inbox, raise disputes, and download Proof Files using same-origin local proxies.",
  serviceHealth: "Service Health",
  serviceHealthNotChecked: "Not checked yet",
  serviceHealthReadyCount: (ready) => `${ready} of 4 ready`,
  checkServiceHealth: "Check Service Health",
  checkingServiceHealth: "Checking…",
  serviceHealthHint:
    "Click Check Service Health to verify the Core Log, Revenue Dept, RTI Service, and Land Service are reachable locally.",
  serviceOfflineWarn: "Browser reports offline mode. Local demo actions require running backend services.",
  svcCoreLog: "Core Log",
  svcRevenue: "Revenue Dept",
  svcRti: "RTI Service",
  svcLand: "Land Service",
  issueSectionTitle: "Issue Revenue Certificate",
  issueSectionSub:
    "Create a synthetic Income, Domicile, or Caste certificate, inspect the off-log Alert Inbox, or submit a citizen dispute bound to the holder key.",
  newCertHeading: "New Certificate Record",
  labelRecordType: "Record Type",
  optIncome: "Income Certificate",
  optDomicile: "Domicile Certificate",
  optCaste: "Caste Certificate",
  labelTiming: "Submission Timing",
  optNormal: "On Time (NORMAL)",
  optLate: "Late (LATE_SUBMISSION)",
  optBackfill: "Backfill (BACKFILL)",
  labelInboxHandle: "Inbox Handle",
  labelSynthBand: "Synthetic Band",
  btnIssueCert: "Issue Certificate",
  btnOpenInbox: "Open Alert Inbox",
  issuedSuccessToggle: "Certificate issued — View response JSON",
  disputeHeading: "Raise Citizen Dispute",
  labelRecordRef: "Record Ref",
  labelTargetEvent: "Target Event ID",
  labelReasonCode: "Reason Code",
  btnSubmitDispute: "Submit Signed Dispute",
  reasonFactual: "Factual error",
  reasonUnauthorized: "Unauthorized issue",
  disputeReasonAltered: "Altered content",
  disputeReasonMissing: "Missing record",
  reasonDuplicate: "Duplicate issue",
  reasonProcedural: "Procedural lapse",
  inboxHeading: (handle, count) => `Alert Inbox (${handle}) — ${count} message(s)`,
  inboxEmpty: "No department alerts recorded for this handle yet.",
  rtiOverviewTitle: "RTI Records Overview",
  rtiOverviewBody:
    "Logs procedural milestones only (receipt, assignment, transfer, response, appeal) with",
  rtiOverviewStrong: "zero question or reply text",
  landOverviewTitle: "Land Records Overview",
  landOverviewBody:
    "Tracks multi-office hand-off chains (registration → initiation → notice → objection → certification → record update). Enforces a single active ownership record per keyed parcel tag, flagging duplicate active entries cleanly.",
  landTagChain: "Linked hand-off chain",
  landTagConflict: "Duplicate parcel conflict check",
  lookupTitle: "Record History & Proof File Lookup",
  lookupSub:
    "Fetch version history from the Public Log or download a signed Proof File to paste or upload on the Verify tab.",
  btnGetHistory: "Get History",
  btnGetLogProof: "Get Log Proof",
  btnGetProofFile: "Get Proof File",
  rawJsonToggle: "Raw JSON Response",

  auditTitle: "Audit Ledger",
  auditSubtitle:
    "Read-only feeds from independent monitors checking record integrity and log consistency. If a monitor cannot be reached, it reports",
  auditSubtitleUnavailable: "Unavailable — Cannot check alerts",
  auditRefreshBtn: "Refresh Monitors",
  auditRefreshingBtn: "Refreshing…",
  rmTitle: "Record Integrity Monitor",
  rmSub:
    "Cross-checks department snapshots against public log commitments, parcel tags, backdating rules, and 30-day RTI deadlines.",
  lmTitle: "Log Consistency Monitor",
  lmSub:
    "Compares public log checkpoints against witness approvals to detect conflicting log versions, consistency failures, and overdue receipts.",
  monitorNotLoaded: "Not loaded",
  monitorNotLoadedHint: "Click Refresh Monitors to poll live status.",
  monitorUnavailableBadge: "Unavailable — Cannot check alerts",
  monitorHealthyBadge: "Healthy (0 alerts)",
  monitorAlertsBadge: (count) => `${count} alert(s)`,
  monitorHealthyNote:
    "Monitor responded normally with no alerts in its current check window. Independence is simulated on a single host in this demo.",
  technicalInfo: "Technical Info",
  whatMonitorsWatchFor: "What These Monitors Watch For",
  alertLabels: {
    tampered: "Content altered",
    deleted: "Record deleted",
    unlogged: "Not logged",
    backdated: "Backdated",
    wrong_hmac_tag: "Tag mismatch",
    RTI_overdue_30d: "RTI overdue (>30d)",
    RTI_responded_late: "Late RTI reply",
    split_view_detected: "Conflicting log versions",
    receipt_timeout_60s: "Receipt overdue (>60s)",
  },

  aboutTitle: "About & Honest Limits",
  aboutSub: "What Bharat Trust Log checks—and what it intentionally does not claim.",
  aboutCloseAria: "Close About and Limits dialog",
  aboutWhatChecksTitle: "What this verifier checks",
  aboutWhatChecksBody:
    "It checks whether a certificate bundle carries valid signatures from pinned demo keys, matches its entry in an append-only log snapshot, and includes approvals from at least two independent witnesses—all locally in your browser.",
  aboutNonGuaranteesTitle: "Honest non-guarantees",
  aboutLimits: [
    {
      title: "Simulated Single-Host Independence",
      body: "In this prototype, issuing departments, the public log, witnesses, and monitors run as separate local processes with separate SQLite databases on one machine. Real-world deployment requires independently operated organizations.",
    },
    {
      title: "Operator & Witness Collusion",
      body: "If the log operator and a majority of witnesses secretly coordinate at the same time, they could show different histories to different people until another auditor or citizen compares checkpoints.",
    },
    {
      title: "Coerced or Colluding Officers",
      body: "Requiring two authorized officers to sign raises the bar against a single compromised account, but cannot prevent two officers who collude or are coerced.",
    },
    {
      title: "Factual Accuracy at Origin",
      body: "A valid match confirms a record matches a signed entry stored as of a saved date. It cannot determine whether the real-world facts entered when the record was created were accurate.",
    },
    {
      title: "Records Before Log Adoption",
      body: "Entries issued before a department's Tracking Start Date are outside log coverage. Older records added later are explicitly marked as late submissions or backfills.",
    },
    {
      title: "Prototype Read-Only Tag Key Note",
      body: "Land-parcel duplicate checks use a keyed hash tag in the prototype. Possession of the prototype's read-only HMAC key could correlate parcel tags within the demo environment.",
    },
  ],
  aboutPrototypeNotice:
    "Synthetic prototype notice: Not an official government portal. Uses synthetic demo records only, with no real personal data, no live government APIs, and no blockchain or tokens.",
  aboutRefFootnote: "Reference Footnote (Model & Threat IDs)",

  navMenuToggle: "Menu",
  navQuickVerify: "Quick Verify",
  navSubVerify: "Check proof files",
  navSubManage: "Issue & get proof",
  navSubAudit: "Live monitor alerts",
  noFileYetPrefix: "No file yet?",
  noFileYetLink: "Create one in Issue & Manage →",
  bentoBadgeOffline: "100% Browser-Local Crypto",
  bentoStatZeroCalls: "Network calls offline",
  bentoStatWitness: "Witness quorum",
  bentoStatMaxFile: "Max proof file",
  bentoNoPiiOff: "Names & documents → Stay off-log",
  bentoNoPiiOn: "Sealed fingerprint → Public log",
  bentoRtiTitle: "30-Day RTI Deadline Check",
  bentoRtiBody: "Flags overdue or late replies factually—without storing question or reply text.",
  bentoLangTitle: "English, हिन्दी & मराठी",
  bentoLangBody: "Switch instantly to simple, everyday language across every screen.",
  step1Issue: "1. Issue Record",
  step2Proof: "2. Get Proof File",
  step3Verify: "3. Verify Offline",
  filterAll: "All Sections",
  filterLookup: "History & Proof",
  btnCopyProof: "Copy JSON",
  copiedLabel: "Copied!",
  btnVerifyNow: "Verify This Proof Now →",
  auditSummaryStatus: "Oversight Status",
  auditSummaryAlerts: "Active Alerts",
  auditSummaryOnline: "Monitors Online",
  auditOnlineCountFmt: (online) => `${online} of 2 online`,
  auditStatusAttention: "Attention Needed",
  auditStatusHealthy: "Responding Normally",

  docTitle: "Bharat Trust Log — Offline Proof Verifier (Synthetic Demo)",
  roleCitizen: "Citizen Verifier",
  roleOfficer: "Department Officer",
  roleAuditor: "Independent Auditor",
  ariaRoleSwitcher: "Workspace role selector",
  ariaStatusConnected: "Log connectivity: Connected — backend reachable",
  ariaStatusDegraded: "Log connectivity: Degraded — backend probe unreachable",
  ariaStatusOffline: "Log connectivity: Offline — local verification only",
  ariaUploadBundle: "Upload certificate proof bundle JSON file",
  ariaAttachDoc: "Attach Record File (Optional) to Recompute Digest",
  ariaWalkthroughNext: "Show next walkthrough step",
  ariaWalkthroughPause: "Pause walkthrough animation",
  ariaWalkthroughPlay: "Play walkthrough animation",
  ariaWalkthroughSteps: "Walkthrough steps",
  ariaWalkthroughStep: (idx, title) => `Show step ${idx}: ${title}`,
  ariaJudgeWalkthrough: "Open 3-minute judge walkthrough guide",
  ariaCloseWalkthrough: "Close walkthrough guide",
  ariaAttackLab: "Sandboxed Insider Attack Lab controls",
};

const HI: Translations = {
  demoBanner: "SYNTHETIC DEMO ONLY — केवल नमूना डेमो (असली निजी जानकारी न डालें)",
  skipToMain: "सीधे मुख्य हिस्से पर जाएँ",
  contrastLabel: "कंट्रास्ट",
  textSizeAria: "अक्षर का आकार",
  decreaseText: "अक्षर छोटे करें",
  defaultText: "सामान्य आकार",
  increaseText: "अक्षर बड़े करें",
  languageAria: "भाषा चुनें",
  brandTitle: "भारत ट्रस्ट लॉग",
  brandSubtitle: "सरकारी रिकॉर्ड की जाँच",
  tabVerify: "जाँचें",
  tabManage: "जारी करें व प्रबंधन",
  tabAudit: "ऑडिट खाता",
  statusConnected: "जुड़ा है",
  statusDegraded: "धीमा/बाधित",
  statusOffline: "ऑफ़लाइन",
  footerAboutLimits: "जानकारी व सीमाएँ",
  footerNote: "केवल नमूना प्रोटोटाइप — यह आधिकारिक सरकारी पोर्टल नहीं है",

  heroTitle: "सरकारी रिकॉर्ड की जाँच करें",
  heroSubtitle:
    "देखें कि आपका प्रमाणपत्र, RTI रिकॉर्ड या ज़मीन की एंट्री सार्वजनिक लॉग से मेल खाती है या नहीं — इंटरनेट के साथ या बिना, बिना लॉगिन।",
  dropzoneTitle: "प्रमाणपत्र की प्रूफ फ़ाइल यहाँ छोड़ें",
  dropzoneHintPrefix: "64 KB तक की",
  dropzoneHintSuffix: "फ़ाइलें स्वीकार हैं · जाँच सीधे आपके ब्राउज़र में होती है",
  chooseFileBtn: "प्रूफ फ़ाइल चुनें",
  fileSizeError: "फ़ाइल 64 KB की सुरक्षा सीमा से बड़ी है।",
  trySample: "नमूना आज़माएँ:",
  sampleValid: "सही प्रमाणपत्र",
  sampleTampered: "बदला हुआ रिकॉर्ड",
  sampleMissing: "प्रूफ अधूरा",
  sampleWitnesses: "कम गवाह",
  simulateStale: "पुराना रिकॉर्ड दिखाएँ (>24 घंटे)",
  advancedToggle: "एडवांस: JSON पेस्ट करें या कुंजी बदलें",
  showLabel: "दिखाएँ ▼",
  hideLabel: "छुपाएँ ▲",
  pasteJsonLabel: "प्रूफ बंडल JSON पेस्ट करें",
  trustKeysetLabel: "भरोसे की कुंजी:",
  keysetLive: "डिफ़ॉल्ट ट्रस्ट कुंजियाँ",
  keysetGolden: "टेस्ट वेक्टर कुंजियाँ",
  verifyOfflineBtn: "ऑफ़लाइन जाँच करें",
  verifyingBtn: "ब्राउज़र में जाँच हो रही है…",
  clearBtn: "साफ़ करें",
  testKeysetWarning: "टेस्ट वेक्टर कुंजियाँ — यह असली ट्रस्ट कुंजी नहीं है",

  walkthroughTitle: "यह कैसे काम करता है",
  walkthroughPause: "रोकें",
  walkthroughPlay: "चलाएँ",
  walkthroughNext: "अगला चरण",
  walkthroughBeats: [
    {
      title: "1. विभाग रिकॉर्ड बनाता और सील करता है",
      caption: "दो अधिकारियों के हस्ताक्षर वाले रिकॉर्ड पर सुरक्षित डिजिटल मुहर लगती है।",
    },
    {
      title: "2. सार्वजनिक लॉग और गवाहों की मंज़ूरी",
      caption: "नई एंट्री लॉग में जुड़ती है और स्वतंत्र गवाह इसकी पुष्टि करते हैं।",
    },
    {
      title: "3. कहीं भी जाँचें, बिना इंटरनेट भी",
      caption: "प्रूफ फ़ाइल अपने ब्राउज़र में डालें — इंटरनेट की ज़रूरत नहीं।",
    },
    {
      title: "4. बदलाव तुरंत पकड़ा जाता है",
      caption: "एक भी अक्षर बदलने पर जाँच तुरंत फ़ेल हो जाती है।",
    },
  ],

  verdictValid: "रिकॉर्ड मिलान हुआ (सेव की गई तारीख़ तक)",
  verdictStale: "रिकॉर्ड मिलान हुआ — तारीख़ पुरानी है (>24 घंटे)",
  verdictInvalid: "जाँच पूरी नहीं हुई — प्रूफ अधूरा या ग़लत है",
  reasonAltered: "हस्ताक्षर ग़लत हैं या रिकॉर्ड में बदलाव हुआ है",
  reasonQuorum: "पर्याप्त स्वतंत्र गवाहों की मंज़ूरी नहीं है",
  reasonMissing: "सार्वजनिक लॉग में यह एंट्री नहीं मिली",
  reasonUntrustedKey: "हस्ताक्षर करने वाली कुंजी विश्वसनीय सूची में नहीं है",
  reasonGeneric: "जाँच पूरी नहीं हो सकी",
  invalidExplanation:
    "यह प्रूफ फ़ाइल ऑफ़लाइन सुरक्षा जाँच में पास नहीं हुई। पूरे और गवाहों द्वारा मंज़ूर किए गए प्रूफ के बिना यह सिस्टम कभी 'सही' नहीं दिखाता।",
  checksCompleted: "ऑफ़लाइन की गई जाँचें",
  timingOnTime: "समय पर",
  timingLate: "देरी से",
  timingBackfill: "पुरानी प्रविष्टि",
  badgeStale: "पुरानी तारीख़ (>24 घंटे)",
  badgeSuspect: "संदिग्ध समय",
  badgeDisputeOpen: "शिकायत दर्ज",
  factIssuer: "जारी करने वाला विभाग",
  factDecisionDate: "फ़ैसले की तारीख़",
  factLoggedDate: "लॉग में दर्ज तारीख़",
  factCheckpointAge: "रिकॉर्ड कितना पुराना है",
  factTrackingStart: "ट्रैकिंग शुरू होने की तारीख़",
  factWitnessApprovals: "गवाहों की मंज़ूरी",
  ageHoursUnit: "घंटे पुराना",
  witnessCountFmt: (count) => `3 में से ${count} गवाहों ने पुष्टि की`,
  mandatoryOfflineWording: (dateUtc) =>
    `यह रिकॉर्ड ${dateUtc} की सेव की गई तारीख़ के अनुसार सार्वजनिक लॉग की एंट्री से मेल खाता है। बिना इंटरनेट (ऑफ़लाइन) इसके बाद हुए बदलाव, रद्द किया गया रिकॉर्ड या दूसरों ने वही लॉग देखा या नहीं, यह नहीं दिख सकता।`,
  technicalProofDetails: "तकनीकी प्रूफ जानकारी",

  refreshTitle: "बाद में हुए बदलाव जाँचें",
  refreshSubtitle: "यह वैकल्पिक है। ऑफ़लाइन जाँच के दौरान यह कभी अपने आप नहीं चलता।",
  refreshBtn: "ऑनलाइन ताज़ा स्थिति जाँचें",
  refreshChecking: "जाँच हो रही है…",
  refreshOfflineHint: "आपका ब्राउज़र अभी ऑफ़लाइन है। इंटरनेट जुड़ने पर ताज़ा स्थिति देख सकेंगे।",
  refreshLatestStatus: "ताज़ा स्थिति:",
  refreshDisputePrefix: "शिकायत:",
  refreshRtiOverdue: "RTI जवाब 30 दिन से ज़्यादा लेट",
  refreshRtiLate: "RTI जवाब देर से मिला (>30 दिन)",
  refreshTreeSize: "कुल लॉग एंट्री:",
  refreshOpenDisputes: "नागरिक की खुली शिकायतें",
  refreshNotFound: "यह रिकॉर्ड नंबर जुड़े हुए सार्वजनिक लॉग में नहीं मिला।",

  trustNoPiiTitle: "निजी जानकारी लॉग में नहीं जाती",
  trustNoPiiBody: "सार्वजनिक लॉग में केवल सुरक्षित कोड (फ़िंगरप्रिंट) रखा जाता है; नाम और कागज़ात बाहर रहते हैं।",
  trustOfflineTitle: "बिना इंटरनेट काम करता है",
  trustOfflineBody: "हस्ताक्षर, लॉग एंट्री और गवाहों की जाँच सीधे आपके ब्राउज़र में होती है।",
  trustHistoryTitle: "हर बदलाव साफ़ दिखता है",
  trustHistoryBody: "सुधार होने पर पुरानी एंट्री मिटाई नहीं जाती, बल्कि नया लिंक किया हुआ वर्ज़न जुड़ता है।",

  diagram1Heading: "प्रूफ फ़ाइल की जाँच कैसे होती है",
  diagram1Sub: "अपनी सुविधा से आसान भाषा या तकनीकी जानकारी देखें।",
  diagram1CardTitle: "जाँच की प्रक्रिया",
  diagram1SimpleSub: "नतीजा दिखाने से पहले हर जाँच आपके डिवाइस पर होती है।",
  diagram1TechSub: "सभी क्रिप्टोग्राफ़िक जाँच बिना इंटरनेट के लोकल रूप से चलती हैं।",
  simpleView: "आसान रूप",
  technicalView: "तकनीकी रूप",
  ifAnyCheckFails: "कोई भी जाँच फ़ेल हो तो",
  flowSteps: [
    {
      simpleTitle: "प्रमाणपत्र फ़ाइल",
      simpleDetail: "सीधे आपके ब्राउज़र में खुलती है",
      techTitle: "W3C VC 2.0 Bundle",
      techDetail: "eddsa-jcs-2022 + strict JSON",
    },
    {
      simpleTitle: "फ़िंगरप्रिंट जाँचें",
      simpleDetail: "देखें कि रिकॉर्ड अपनी मुहर से मेल खाता है",
      techTitle: "Commitment Digest",
      techDetail: 'SHA-256("BTL:v1" || N || SHA-256(D))',
    },
    {
      simpleTitle: "अधिकारियों के हस्ताक्षर",
      simpleDetail: "भरोसेमंद विभागीय कुंजियाँ जाँचता है",
      techTitle: "Envelope Signatures",
      techDetail: "RFC 8785 JCS + Ed25519",
    },
    {
      simpleTitle: "सार्वजनिक लॉग एंट्री",
      simpleDetail: "एंट्री और 3 में से 2 गवाहों की पुष्टि",
      techTitle: "Log & Witness Quorum",
      techDetail: "RFC 9162 + C2SP v1.1.0 (>=2/3)",
    },
  ],
  flowVerifiedSimple: "मिलान हुआ",
  flowVerifiedSimpleSub: "सेव तारीख़ के अनुसार",
  flowInvalidSimple: "जाँच फ़ेल",
  flowInvalidSimpleSub: "अधूरा या बदला हुआ",

  oversightHeading: "स्वतंत्र निगरानी कैसे काम करती है",
  oversightSub: "अलग-अलग सिस्टम रिकॉर्ड और लॉग की जाँच करते हैं ताकि चुपचाप बदलाव न हो सके।",
  pillar1Title: "विभाग के रिकॉर्ड",
  pillar1Body:
    "विभाग निजी जानकारी अपने पास सुरक्षित रखते हैं और केवल दो अधिकारियों द्वारा साइन किया गया कोड लॉग में भेजते हैं।",
  pillar2Title: "स्वतंत्र गवाह",
  pillar2Body:
    "तीन में से कम से कम दो गवाह जाँचते हैं कि लॉग सिर्फ़ आगे बढ़ा है, तभी वे नई तारीख़ पर मुहर लगाते हैं।",
  pillar3Title: "बदलाव छिपते नहीं",
  pillar3Body:
    "सुधार, रद्द होना या नागरिक की शिकायत पुरानी एंट्री से जुड़ी रहती है—कुछ भी चुपचाप नहीं मिटता।",

  boundaryCardTitle: "सुरक्षा सीमाएँ और निगरानी",
  boundarySimpleSub: "कोई एक सिस्टम खुद रिकॉर्ड बनाकर खुद ही उसकी सच्चाई नहीं बता सकता।",
  boundaryTechSub: "TB-1, TB-2, TB-3 और TB-4 का बँटवारा (इस डेमो में एक ही कंप्यूटर पर अलग प्रोसेस)।",
  boundaryDeptTitle: "जारी करने वाले विभाग",
  boundaryDeptSimple:
    "प्रमाणपत्र, RTI अपडेट और ज़मीन की एंट्री बनाते हैं। निजी जानकारी अपने सिस्टम में ही रखते हैं।",
  boundaryDeptTags: ["राजस्व", "RTI", "ज़मीन"],
  boundaryLink1Simple: "केवल सुरक्षित कोड",
  boundaryLogTitle: "सार्वजनिक लॉग (सिर्फ़ जोड़ने वाला)",
  boundaryLogSimple:
    "सारे कोड तारीख़ के क्रम में रखता है ताकि पुराने रिकॉर्ड बदलावों के साथ दिखते रहें।",
  boundaryLogBadgeSimple: "कोई निजी जानकारी नहीं रखी जाती",
  boundaryLink2Simple: "साइन की गई तारीख़ें",
  boundaryWitnessTitle: "स्वतंत्र गवाह (3 में से 2)",
  boundaryWitnessSimple: "नई स्थिति पर मुहर लगाने से पहले जाँचते हैं कि पिछला लॉग बदला नहीं है।",
  boundaryAuditorTitle: "स्वतंत्र निरीक्षक",
  boundaryAuditorSimple:
    "बदले या मिटाए गए रिकॉर्ड, लेट RTI और अलग-अलग लॉग संस्करणों पर नज़र रखते हैं।",

  scenariosHeading: "डेमो परिदृश्य देखें",
  scenariosSub: "सरकारी प्रक्रिया पर आधारित नमूना डेमो — किसी भी कार्ड पर क्लिक करें।",
  readHonestLimits: "सीमाएँ पढ़ें",
  openScenario: "डेमो खोलें",
  scenarioRevTitle: "राजस्व प्रमाणपत्र",
  scenarioRevBody: "आय, निवास और जाति प्रमाणपत्र — जुड़े हुए सुधार और रद्द होने की जानकारी।",
  scenarioRtiTitle: "RTI रिकॉर्ड",
  scenarioRtiBody: "30-दिन की समय-सीमा की जाँच, बिना सवाल या जवाब का पाठ सेव किए।",
  scenarioLandTitle: "ज़मीन नामांतरण (म्यूटेशन)",
  scenarioLandBody: "कई दफ़्तरों की प्रक्रिया और एक ही ज़मीन के डुप्लीकेट दावे की जाँच।",

  manageTitle: "जारी करें व प्रबंधन",
  manageSubtitle:
    "नमूना विभागीय डेमो। यहाँ प्रमाणपत्र जारी करें, अलर्ट इनबॉक्स देखें, शिकायत दर्ज करें और प्रूफ फ़ाइल डाउनलोड करें।",
  serviceHealth: "सेवाओं की स्थिति",
  serviceHealthNotChecked: "अभी जाँचा नहीं गया",
  serviceHealthReadyCount: (ready) => `4 में से ${ready} चालू`,
  checkServiceHealth: "सेवाएँ जाँचें",
  checkingServiceHealth: "जाँच हो रही है…",
  serviceHealthHint:
    "यह देखने के लिए 'सेवाएँ जाँचें' पर क्लिक करें कि मुख्य लॉग, राजस्व, RTI और ज़मीन सेवाएँ चालू हैं या नहीं।",
  serviceOfflineWarn: "ब्राउज़र ऑफ़लाइन है। डेमो चलाने के लिए लोकल बैकएंड सेवाएँ चालू होनी चाहिए।",
  svcCoreLog: "मुख्य लॉग",
  svcRevenue: "राजस्व विभाग",
  svcRti: "RTI सेवा",
  svcLand: "ज़मीन सेवा",
  issueSectionTitle: "राजस्व प्रमाणपत्र जारी करें",
  issueSectionSub:
    "नमूना आय, निवास या जाति प्रमाणपत्र बनाएँ, अलर्ट इनबॉक्स देखें या नागरिक की शिकायत दर्ज करें।",
  newCertHeading: "नया प्रमाणपत्र बनाएँ",
  labelRecordType: "प्रमाणपत्र का प्रकार",
  optIncome: "आय प्रमाणपत्र",
  optDomicile: "निवास प्रमाणपत्र",
  optCaste: "जाति प्रमाणपत्र",
  labelTiming: "जमा करने का समय",
  optNormal: "समय पर (NORMAL)",
  optLate: "देरी से (LATE_SUBMISSION)",
  optBackfill: "पुरानी एंट्री (BACKFILL)",
  labelInboxHandle: "इनबॉक्स नाम (हैंडल)",
  labelSynthBand: "नमूना श्रेणी (Band)",
  btnIssueCert: "प्रमाणपत्र जारी करें",
  btnOpenInbox: "अलर्ट इनबॉक्स देखें",
  issuedSuccessToggle: "प्रमाणपत्र जारी हुआ — JSON देखें",
  disputeHeading: "नागरिक की शिकायत दर्ज करें",
  labelRecordRef: "रिकॉर्ड नंबर (Ref)",
  labelTargetEvent: "इवेंट आईडी (Event ID)",
  labelReasonCode: "शिकायत का कारण",
  btnSubmitDispute: "शिकायत दर्ज करें",
  reasonFactual: "तथ्यों की ग़लती",
  reasonUnauthorized: "बिना अनुमति जारी",
  disputeReasonAltered: "रिकॉर्ड में बदलाव",
  disputeReasonMissing: "रिकॉर्ड गायब है",
  reasonDuplicate: "डुप्लीकेट जारी हुआ",
  reasonProcedural: "प्रक्रिया में कमी",
  inboxHeading: (handle, count) => `अलर्ट इनबॉक्स (${handle}) — ${count} संदेश`,
  inboxEmpty: "इस नाम के लिए अभी कोई सूचना नहीं है।",
  rtiOverviewTitle: "RTI रिकॉर्ड जानकारी",
  rtiOverviewBody: "केवल प्रक्रिया की तारीख़ें (प्राप्ति, ट्रांसफ़र, जवाब, अपील) दर्ज होती हैं —",
  rtiOverviewStrong: "सवाल या जवाब का कोई पाठ सेव नहीं होता",
  landOverviewTitle: "ज़मीन रिकॉर्ड जानकारी",
  landOverviewBody:
    "कई दफ़्तरों की पूरी श्रृंखला (पंजीकरण → सूचना → आपत्ति → प्रमाणन → अपडेट) ट्रैक करता है। एक ही ज़मीन के डुप्लीकेट सक्रिय रिकॉर्ड को तुरंत रोकता है।",
  landTagChain: "जुड़ी हुई प्रक्रिया श्रृंखला",
  landTagConflict: "डुप्लीकेट ज़मीन जाँच",
  lookupTitle: "रिकॉर्ड इतिहास और प्रूफ फ़ाइल",
  lookupSub: "सार्वजनिक लॉग से इतिहास निकालें या प्रूफ फ़ाइल डाउनलोड कर के 'जाँचें' टैब पर जाँचें।",
  btnGetHistory: "इतिहास देखें",
  btnGetLogProof: "लॉग प्रूफ देखें",
  btnGetProofFile: "प्रूफ फ़ाइल लें",
  rawJsonToggle: "पूरा JSON देखें",

  auditTitle: "ऑडिट खाता (Audit Ledger)",
  auditSubtitle:
    "रिकॉर्ड और लॉग की जाँच करने वाले स्वतंत्र मॉनिटर की ताज़ा सूचना। अगर मॉनिटर न मिले तो यह साफ दिखाता है:",
  auditSubtitleUnavailable: "अनुपलब्ध — अलर्ट की जाँच नहीं हो सकी",
  auditRefreshBtn: "मॉनिटर ताज़ा करें",
  auditRefreshingBtn: "ताज़ा हो रहा है…",
  rmTitle: "रिकॉर्ड सुरक्षा मॉनिटर",
  rmSub: "विभाग के रिकॉर्ड की तुलना सार्वजनिक लॉग, डुप्लीकेट टैग, पुरानी तारीख़ और 30-दिन RTI सीमा से करता है।",
  lmTitle: "लॉग निरंतरता मॉनिटर",
  lmSub: "गवाहों की मंज़ूरी की तुलना कर के अलग-अलग लॉग संस्करण और लेट रसीद पकड़ता है।",
  monitorNotLoaded: "लोड नहीं हुआ",
  monitorNotLoadedHint: "ताज़ा स्थिति देखने के लिए 'मॉनिटर ताज़ा करें' दबाएँ।",
  monitorUnavailableBadge: "अनुपलब्ध — अलर्ट की जाँच नहीं हो सकी",
  monitorHealthyBadge: "सही (0 अलर्ट)",
  monitorAlertsBadge: (count) => `${count} अलर्ट`,
  monitorHealthyNote:
    "मॉनिटर ने सामान्य जवाब दिया और कोई अलर्ट नहीं मिला। (इस डेमो में सभी सेवाएँ एक ही कंप्यूटर पर हैं।)",
  technicalInfo: "तकनीकी जानकारी",
  whatMonitorsWatchFor: "ये मॉनिटर किन बातों पर नज़र रखते हैं",
  alertLabels: {
    tampered: "रिकॉर्ड में बदलाव",
    deleted: "रिकॉर्ड मिटाया गया",
    unlogged: "लॉग में दर्ज नहीं",
    backdated: "पुरानी तारीख़ डाला गया",
    wrong_hmac_tag: "टैग मेल नहीं खाया",
    RTI_overdue_30d: "RTI 30 दिन से लेट",
    RTI_responded_late: "RTI जवाब देर से",
    split_view_detected: "लॉग में अलग-अलग संस्करण",
    receipt_timeout_60s: "रसीद लेट (>60 सेकंड)",
  },

  aboutTitle: "जानकारी और ईमानदार सीमाएँ",
  aboutSub: "भारत ट्रस्ट लॉग क्या जाँचता है—और क्या दावा नहीं करता।",
  aboutCloseAria: "जानकारी और सीमाएँ बंद करें",
  aboutWhatChecksTitle: "यह जाँचकर्ता क्या जाँचता है",
  aboutWhatChecksBody:
    "यह देखता है कि प्रूफ फ़ाइल पर भरोसेमंद डेमो कुंजियों के हस्ताक्षर सही हैं या नहीं, वह सार्वजनिक लॉग से मेल खाती है या नहीं, और उस पर कम से कम दो स्वतंत्र गवाहों की मंज़ूरी है या नहीं—सब आपके ब्राउज़र में।",
  aboutNonGuaranteesTitle: "सीमाएँ (यह क्या गारंटी नहीं देता)",
  aboutLimits: [
    {
      title: "एक ही कंप्यूटर पर नमूना डेमो",
      body: "इस प्रोटोटाइप में विभाग, लॉग, गवाह और मॉनिटर एक ही मशीन पर अलग-अलग प्रोसेस में चलते हैं। असली इस्तेमाल में ये अलग-अलग स्वतंत्र संस्थाओं द्वारा चलाए जाने चाहिए।",
    },
    {
      title: "ऑपरेटर और गवाहों की मिलीभगत",
      body: "यदि लॉग चलाने वाले और ज़्यादातर गवाह एक साथ मिल जाएँ, तो वे अलग लोगों को अलग इतिहास दिखा सकते हैं जब तक कोई अन्य निरीक्षक उसकी जाँच न करे।",
    },
    {
      title: "दबाव या मिलीभगत वाले अधिकारी",
      body: "दो अधिकारियों के हस्ताक्षर से एक गलत खाते का ख़तरा कम होता है, लेकिन अगर दोनों मिल जाएँ या उन पर दबाव हो तो यह रोक नहीं सकता।",
    },
    {
      title: "मूल जानकारी की सच्चाई",
      body: "सही मिलान का मतलब है कि रिकॉर्ड सेव तारीख़ पर लॉग में दर्ज हुआ था। यह साबित नहीं कर सकता कि शुरू में भरी गई असल ज़िंदगी की जानकारी सही थी या नहीं।",
    },
    {
      title: "लॉग शुरू होने से पहले के रिकॉर्ड",
      body: "ट्रैकिंग शुरू होने की तारीख़ से पहले बने रिकॉर्ड लॉग के बाहर होते हैं। बाद में जोड़े गए पुराने रिकॉर्ड अलग से लेट या पुरानी एंट्री दिखते हैं।",
    },
    {
      title: "प्रोटोटाइप टैग कुंजी नोट",
      body: "ज़मीन के डुप्लीकेट जाँच के लिए नमूना HMAC कुंजी का उपयोग होता है। इस प्रोटोटाइप में उस कुंजी से टैग आपस में जोड़े जा सकते हैं।",
    },
  ],
  aboutPrototypeNotice:
    "नमूना प्रोटोटाइप सूचना: यह आधिकारिक सरकारी पोर्टल नहीं है। केवल नमूना डेटा है; कोई असली निजी जानकारी, सरकारी API या ब्लॉकचेन नहीं है।",
  aboutRefFootnote: "तकनीकी संदर्भ नोट (मॉडल व थ्रेट ID)",

  navMenuToggle: "मेनू",
  navQuickVerify: "तुरंत जाँचें",
  navSubVerify: "प्रूफ फ़ाइल जाँचें",
  navSubManage: "जारी करें व प्रूफ लें",
  navSubAudit: "ताज़ा मॉनिटर अलर्ट",
  noFileYetPrefix: "फ़ाइल नहीं है?",
  noFileYetLink: "जारी करें टैब में नई बनाएँ →",
  bentoBadgeOffline: "100% ब्राउज़र में जाँच",
  bentoStatZeroCalls: "ऑफ़लाइन इंटरनेट कॉल",
  bentoStatWitness: "गवाहों की मंज़ूरी",
  bentoStatMaxFile: "अधिकतम फ़ाइल आकार",
  bentoNoPiiOff: "नाम व कागज़ात → बाहर सुरक्षित",
  bentoNoPiiOn: "सील्ड कोड → सार्वजनिक लॉग",
  bentoRtiTitle: "30-दिन RTI समय-सीमा जाँच",
  bentoRtiBody: "सवाल या जवाब का पाठ सेव किए बिना लेट जवाब की सूचना दिखाता है।",
  bentoLangTitle: "English, हिन्दी व मराठी",
  bentoLangBody: "पूरी वेबसाइट को तुरंत आसान भाषा में बदलें।",
  step1Issue: "1. रिकॉर्ड बनाएँ",
  step2Proof: "2. प्रूफ फ़ाइल लें",
  step3Verify: "3. ऑफ़लाइन जाँचें",
  filterAll: "सभी विभाग",
  filterLookup: "इतिहास व प्रूफ",
  btnCopyProof: "JSON कॉपी करें",
  copiedLabel: "कॉपी हुआ!",
  btnVerifyNow: "इस प्रूफ को अभी जाँचें →",
  auditSummaryStatus: "निगरानी स्थिति",
  auditSummaryAlerts: "सक्रिय अलर्ट",
  auditSummaryOnline: "चालू मॉनिटर",
  auditOnlineCountFmt: (online) => `2 में से ${online} चालू`,
  auditStatusAttention: "ध्यान ज़रूरी",
  auditStatusHealthy: "सामान्य जवाब",

  docTitle: "भारत ट्रस्ट लॉग — ऑफ़लाइन प्रमाण जांचकर्ता (नमूना डेमो)",
  roleCitizen: "नागरिक जांचकर्ता",
  roleOfficer: "विभागीय अधिकारी",
  roleAuditor: "स्वतंत्र निरीक्षक",
  ariaRoleSwitcher: "भूमिका चुनें",
  ariaStatusConnected: "लॉग कनेक्शन: जुड़ा है — सेवा उपलब्ध",
  ariaStatusDegraded: "लॉग कनेक्शन: बाधित — बैकएंड जाँच विफल",
  ariaStatusOffline: "लॉग कनेक्शन: ऑफ़लाइन — केवल ब्राउज़र जाँच",
  ariaUploadBundle: "प्रमाणपत्र प्रूफ बंडल JSON फ़ाइल अपलोड करें",
  ariaAttachDoc: "डाइजेस्ट दोबारा जाँचने के लिए रिकॉर्ड फ़ाइल जोड़ें",
  ariaWalkthroughNext: "अगला चरण दिखाएँ",
  ariaWalkthroughPause: "एनीमेशन रोकें",
  ariaWalkthroughPlay: "एनीमेशन चलाएँ",
  ariaWalkthroughSteps: "परिचय के चरण",
  ariaWalkthroughStep: (idx, title) => `चरण ${idx} दिखाएँ: ${title}`,
  ariaJudgeWalkthrough: "3-मिनट डेमो मार्गदर्शिका खोलें",
  ariaCloseWalkthrough: "डेमो मार्गदर्शिका बंद करें",
  ariaAttackLab: "सैंडबॉक्स इनसाइडर अटैक लैब नियंत्रण",
};

const MR: Translations = {
  demoBanner: "SYNTHETIC DEMO ONLY — फक्त नमुना डेमो (खरी वैयक्तिक माहिती टाकू नका)",
  skipToMain: "थेट मुख्य भागावर जा",
  contrastLabel: "कॉन्ट्रास्ट",
  textSizeAria: "अक्षरांचा आकार",
  decreaseText: "अक्षरे लहान करा",
  defaultText: "नेहमीचा आकार",
  increaseText: "अक्षरे मोठी करा",
  languageAria: "भाषा निवडा",
  brandTitle: "भारत ट्रस्ट लॉग",
  brandSubtitle: "सरकारी दाखल्यांची पडताळणी",
  tabVerify: "तपासा",
  tabManage: "दाखले व व्यवस्थापन",
  tabAudit: "ऑडिट खाते",
  statusConnected: "जोडलेले",
  statusDegraded: "मर्यादित",
  statusOffline: "ऑफलाइन",
  footerAboutLimits: "माहिती व मर्यादा",
  footerNote: "फक्त नमुना प्रोटोटाइप — हे अधिकृत सरकारी पोर्टल नाही",

  heroTitle: "सरकारी दाखला किंवा नोंद तपासा",
  heroSubtitle:
    "तुमचे प्रमाणपत्र, माहितीचा अधिकार (RTI) नोंद किंवा जमिनीची नोंद सार्वजनिक लॉगशी जुळते का ते तपासा — इंटरनेट असो वा नसो, लॉगिनशिवाय.",
  dropzoneTitle: "प्रमाणपत्राची प्रूफ फाईल इथे टाका",
  dropzoneHintPrefix: "64 KB पर्यंतच्या",
  dropzoneHintSuffix: "फाईल चालतात · तपासणी थेट तुमच्या ब्राउझरमध्ये होते",
  chooseFileBtn: "प्रूफ फाईल निवडा",
  fileSizeError: "ही फाईल 64 KB च्या मर्यादेपेक्षा मोठी आहे.",
  trySample: "नमुना वापरून पहा:",
  sampleValid: "योग्य प्रमाणपत्र",
  sampleTampered: "बदल केलेला दाखला",
  sampleMissing: "पुरावा नाही",
  sampleWitnesses: "कमी साक्षीदार",
  simulateStale: "जुनी तारीख दाखवा (>24 तास)",
  advancedToggle: "जास्तीचे पर्याय: JSON पेस्ट करा किंवा की बदला",
  showLabel: "दाखवा ▼",
  hideLabel: "लपवा ▲",
  pasteJsonLabel: "प्रूफ बंडल JSON इथे पेस्ट करा",
  trustKeysetLabel: "विश्वासाची की:",
  keysetLive: "मूळ ट्रस्ट की",
  keysetGolden: "टेस्ट वेक्टर की",
  verifyOfflineBtn: "ऑफलाइन तपासा",
  verifyingBtn: "ब्राउझरमध्ये तपासत आहे…",
  clearBtn: "साफ करा",
  testKeysetWarning: "टेस्ट वेक्टर की — ही खरी ट्रस्ट की नाही",

  walkthroughTitle: "हे कसे काम करते",
  walkthroughPause: "थांबवा",
  walkthroughPlay: "सुरू करा",
  walkthroughNext: "पुढचा टप्पा",
  walkthroughBeats: [
    {
      title: "1. विभाग दाखला तयार करून सील करतो",
      caption: "दोन अधिकाऱ्यांच्या सहीनंतर दाखल्याला सुरक्षित डिजिटल खूण (कोड) लावली जाते.",
    },
    {
      title: "2. सार्वजनिक लॉगवर नोंद व साक्षीदारांची मंजुरी",
      caption: "नोंद लॉगमध्ये जोडली जाते आणि स्वतंत्र साक्षीदार तिची खात्री करतात.",
    },
    {
      title: "3. कुठेही तपासा, इंटरनेटशिवायही",
      caption: "प्रूफ फाईल ब्राउझरमध्ये टाका — इंटरनेटची गरज नाही.",
    },
    {
      title: "4. बदल लगेच पकडला जातो",
      caption: "एक जरी अक्षर बदलले तरी तपासणी लगेच नाकारली जाते.",
    },
  ],

  verdictValid: "नोंद जुळली (जतन केलेल्या तारखेनुसार)",
  verdictStale: "नोंद जुळली — पण तारीख जुनी आहे (>24 तास)",
  verdictInvalid: "पडताळणी झाली नाही — पुरावा नाही किंवा चुकीचा आहे",
  reasonAltered: "सही चुकीची आहे किंवा दाखल्यात बदल केला आहे",
  reasonQuorum: "पुरेशा स्वतंत्र साक्षीदारांची मंजुरी नाही",
  reasonMissing: "सार्वजनिक लॉगमध्ये ही नोंद सापडली नाही",
  reasonUntrustedKey: "सही करणारी की विश्वासार्ह यादीत नाही",
  reasonGeneric: "तपासणी पूर्ण होऊ शकली नाही",
  invalidExplanation:
    "ही प्रूफ फाईल ऑफलाइन सुरक्षा तपासणीत पास झाली नाही. पूर्ण आणि साक्षीदारांनी मंजूर केलेल्या पुराव्याशिवाय ही सिस्टीम कधीही 'योग्य' दाखवत नाही.",
  checksCompleted: "ऑफलाइन केलेल्या तपासण्या",
  timingOnTime: "वेळेवर",
  timingLate: "उशिरा",
  timingBackfill: "जुनी नोंद",
  badgeStale: "जुनी तारीख (>24 तास)",
  badgeSuspect: "संशयास्पद वेळ",
  badgeDisputeOpen: "तक्रार नोंदवली",
  factIssuer: "दाखला देणारा विभाग",
  factDecisionDate: "निर्णयाची तारीख",
  factLoggedDate: "लॉगवर नोंद झाल्याची तारीख",
  factCheckpointAge: "नोंद किती जुनी आहे",
  factTrackingStart: "ट्रॅकिंग सुरू झाल्याची तारीख",
  factWitnessApprovals: "साक्षीदारांची मंजुरी",
  ageHoursUnit: "तास जुनी",
  witnessCountFmt: (count) => `3 पैकी ${count} साक्षीदारांची खात्री`,
  mandatoryOfflineWording: (dateUtc) =>
    `ही नोंद ${dateUtc} या जतन केलेल्या तारखेनुसार सार्वजनिक लॉगमधील नोंदीशी जुळते. इंटरनेटशिवाय (ऑफलाइन) यानंतर केलेले बदल, रद्द झालेली नोंद किंवा इतरांनी तोच लॉग पाहिला की नाही हे दिसू शकत नाही.`,
  technicalProofDetails: "तांत्रिक पुरावा तपशील",

  refreshTitle: "नंतरचे बदल तपासा",
  refreshSubtitle: "हा ऐच्छिक पर्याय आहे. ऑफलाइन तपासणीदरम्यान हे कधीही आपोआप चालत नाही.",
  refreshBtn: "ऑनलाइन ताजी स्थिती तपासा",
  refreshChecking: "तपासत आहे…",
  refreshOfflineHint: "तुमचा ब्राउझर ऑफलाइन आहे. इंटरनेट जोडल्यावर ताजी स्थिती पाहता येईल.",
  refreshLatestStatus: "ताजी स्थिती:",
  refreshDisputePrefix: "तक्रार:",
  refreshRtiOverdue: "RTI उत्तराला 30 दिवसांपेक्षा जास्त उशीर",
  refreshRtiLate: "RTI उत्तर उशिरा आले (>30 दिवस)",
  refreshTreeSize: "एकूण लॉग नोंदी:",
  refreshOpenDisputes: "नागरिकांच्या उघड्या तक्रारी",
  refreshNotFound: "हा नोंद क्रमांक जोडलेल्या सार्वजनिक लॉगवर सापडला नाही.",

  trustNoPiiTitle: "वैयक्तिक माहिती लॉगवर जात नाही",
  trustNoPiiBody: "सार्वजनिक लॉगवर फक्त सुरक्षित कोड ठेवला जातो; नावे आणि कागदपत्रे विभागाकडेच राहतात.",
  trustOfflineTitle: "इंटरनेटशिवाय चालते",
  trustOfflineBody: "सही, लॉग नोंद आणि साक्षीदारांची तपासणी थेट तुमच्या ब्राउझरमध्ये होते.",
  trustHistoryTitle: "प्रत्येक बदल स्पष्ट दिसतो",
  trustHistoryBody: "दुरुस्ती झाल्यास जुनी नोंद खोडली जात नाही, तर नवीन जोडलेली आवृत्ती दिसते.",

  diagram1Heading: "प्रूफ फाईलची तपासणी कशी होते",
  diagram1Sub: "सोप्या भाषेत किंवा तांत्रिक पद्धतीने माहिती पहा.",
  diagram1CardTitle: "तपासणीची प्रक्रिया",
  diagram1SimpleSub: "निकाल दाखवण्याआधी प्रत्येक तपासणी तुमच्या डिव्हाइसवर होते.",
  diagram1TechSub: "सर्व तांत्रिक तपासण्या इंटरनेटशिवाय लोकल पद्धतीने होतात.",
  simpleView: "सोपी माहिती",
  technicalView: "तांत्रिक माहिती",
  ifAnyCheckFails: "कोणतीही तपासणी चुकल्यास",
  flowSteps: [
    {
      simpleTitle: "प्रमाणपत्र फाईल",
      simpleDetail: "थेट तुमच्या ब्राउझरमध्ये उघडते",
      techTitle: "W3C VC 2.0 Bundle",
      techDetail: "eddsa-jcs-2022 + strict JSON",
    },
    {
      simpleTitle: "सुरक्षित कोड तपासा",
      simpleDetail: "नोंद आपल्या मूळ सीलशी जुळते का ते पहा",
      techTitle: "Commitment Digest",
      techDetail: 'SHA-256("BTL:v1" || N || SHA-256(D))',
    },
    {
      simpleTitle: "अधिकाऱ्यांच्या सह्या",
      simpleDetail: "विश्वासार्ह विभागीय की तपासते",
      techTitle: "Envelope Signatures",
      techDetail: "RFC 8785 JCS + Ed25519",
    },
    {
      simpleTitle: "सार्वजनिक लॉग नोंद",
      simpleDetail: "नोंद आणि 3 पैकी 2 साक्षीदारांची खात्री",
      techTitle: "Log & Witness Quorum",
      techDetail: "RFC 9162 + C2SP v1.1.0 (>=2/3)",
    },
  ],
  flowVerifiedSimple: "जुळले",
  flowVerifiedSimpleSub: "जतन तारखेनुसार",
  flowInvalidSimple: "जुळले नाही",
  flowInvalidSimpleSub: "अपूर्ण किंवा बदललेले",

  oversightHeading: "स्वतंत्र देखरेख कशी चालते",
  oversightSub: "वेगवेगळ्या यंत्रणा नोंदी आणि लॉग तपासतात, त्यामुळे गुपचूप बदल लपून राहत नाही.",
  pillar1Title: "विभागाचे दाखले",
  pillar1Body:
    "विभाग वैयक्तिक माहिती स्वतःकडे ठेवतात आणि दोन अधिकाऱ्यांनी सही केलेला फक्त सुरक्षित कोड लॉगवर पाठवतात.",
  pillar2Title: "स्वतंत्र साक्षीदार",
  pillar2Body:
    "तीनपैकी किमान दोन साक्षीदार लॉग पुढेच वाढला आहे याची खात्री करून तारखेवर सही करतात.",
  pillar3Title: "बदल उघड राहतात",
  pillar3Body:
    "दुरुस्ती, रद्द करणे किंवा नागरिकाची तक्रार जुन्या नोंदीशी जोडली जाते — काहीही गुपचूप खोडले जात नाही.",

  boundaryCardTitle: "सुरक्षा मर्यादा व देखरेख",
  boundarySimpleSub: "कोणतीही एक यंत्रणा स्वतः दाखला देऊन स्वतःच तो खरा ठरवत नाही.",
  boundaryTechSub: "TB-1, TB-2, TB-3 आणि TB-4 वेगवेगळे भाग (या डेमोत एकाच संगणकावर वेगवेगळे प्रोसेस).",
  boundaryDeptTitle: "दाखले देणारे विभाग",
  boundaryDeptSimple:
    "प्रमाणपत्र, RTI अपडेट आणि जमिनीच्या नोंदी तयार करतात. वैयक्तिक माहिती आपल्याकडेच ठेवतात.",
  boundaryDeptTags: ["महसूल", "RTI", "जमीन"],
  boundaryLink1Simple: "फक्त सुरक्षित कोड",
  boundaryLogTitle: "सार्वजनिक लॉग (फक्त नोंद जोडणारा)",
  boundaryLogSimple:
    "सर्व कोड तारखेनुसार साठवतो, त्यामुळे जुन्या नोंदी बदलांसोबत दिसत राहतात.",
  boundaryLogBadgeSimple: "वैयक्तिक माहिती साठवली जात नाही",
  boundaryLink2Simple: "सही केलेल्या तारखा",
  boundaryWitnessTitle: "स्वतंत्र साक्षीदार (3 पैकी 2)",
  boundaryWitnessSimple: "नवीन तारखेवर सही करण्याआधी जुना लॉग बदलला नाही याची खात्री करतात.",
  boundaryAuditorTitle: "स्वतंत्र तपासनीस",
  boundaryAuditorSimple:
    "बदललेले किंवा खोडलेले दाखले, उशीर झालेले RTI आणि वेगवेगळ्या लॉग नोंदींवर लक्ष ठेवतात.",

  scenariosHeading: "डेमो उदाहरणे पहा",
  scenariosSub: "सरकारी कामावर आधारित नमुना उदाहरणे — उघडण्यासाठी कार्डावर क्लिक करा.",
  readHonestLimits: "मर्यादा वाचा",
  openScenario: "डेमो उघडा",
  scenarioRevTitle: "महसूल प्रमाणपत्रे",
  scenarioRevBody: "उत्पन्न, रहिवासी व जात प्रमाणपत्रे — दुरुस्त्या आणि रद्द नोंदींची साखळी.",
  scenarioRtiTitle: "RTI (माहितीचा अधिकार) नोंदी",
  scenarioRtiBody: "30 दिवसांच्या मुदतीची तपासणी, प्रश्न किंवा उत्तराचा मजकूर न ठेवता.",
  scenarioLandTitle: "जमीन फेरफार नोंदी",
  scenarioLandBody: "वेगवेगळ्या कार्यालयांची साखळी आणि एकाच जमिनीची दुहेरी नोंद तपासणी.",

  manageTitle: "दाखले व व्यवस्थापन",
  manageSubtitle:
    "नमुना विभागीय डेमो. इथे दाखला काढा, सूचना इनबॉक्स पहा, तक्रार नोंदवा आणि प्रूफ फाईल डाउनलोड करा.",
  serviceHealth: "सेवांची स्थिती",
  serviceHealthNotChecked: "अजून तपासले नाही",
  serviceHealthReadyCount: (ready) => `4 पैकी ${ready} चालू`,
  checkServiceHealth: "सेवा तपासा",
  checkingServiceHealth: "तपासत आहे…",
  serviceHealthHint:
    "मुख्य लॉग, महसूल, RTI आणि जमीन सेवा चालू आहेत का ते पाहण्यासाठी 'सेवा तपासा' दाबा.",
  serviceOfflineWarn: "ब्राउझर ऑफलाइन आहे. डेमोसाठी लोकल बॅकएंड सेवा सुरू असणे आवश्यक आहे.",
  svcCoreLog: "मुख्य लॉग",
  svcRevenue: "महसूल विभाग",
  svcRti: "RTI सेवा",
  svcLand: "जमीन सेवा",
  issueSectionTitle: "महसूल प्रमाणपत्र काढा",
  issueSectionSub:
    "नमुना उत्पन्न, रहिवासी किंवा जात प्रमाणपत्र तयार करा, सूचना इनबॉक्स पहा किंवा नागरिकाची तक्रार नोंदवा.",
  newCertHeading: "नवीन प्रमाणपत्र तयार करा",
  labelRecordType: "प्रमाणपत्राचा प्रकार",
  optIncome: "उत्पन्न प्रमाणपत्र",
  optDomicile: "रहिवासी प्रमाणपत्र",
  optCaste: "जात प्रमाणपत्र",
  labelTiming: "नोंदणीची वेळ",
  optNormal: "वेळेवर (NORMAL)",
  optLate: "उशिरा (LATE_SUBMISSION)",
  optBackfill: "जुनी नोंद (BACKFILL)",
  labelInboxHandle: "इनबॉक्स नाव (हँडल)",
  labelSynthBand: "नमुना गट (Band)",
  btnIssueCert: "प्रमाणपत्र काढा",
  btnOpenInbox: "सूचना इनबॉक्स उघडा",
  issuedSuccessToggle: "प्रमाणपत्र तयार झाले — JSON पहा",
  disputeHeading: "नागरिकाची तक्रार नोंदवा",
  labelRecordRef: "नोंद क्रमांक (Ref)",
  labelTargetEvent: "इव्हेंट आयडी (Event ID)",
  labelReasonCode: "तक्रारीचे कारण",
  btnSubmitDispute: "तक्रार पाठवा",
  reasonFactual: "माहितीत चूक",
  reasonUnauthorized: "परवानगीशिवाय जारी",
  disputeReasonAltered: "दाखल्यात बदल",
  disputeReasonMissing: "नोंद गायब आहे",
  reasonDuplicate: "दुहेरी दाखला",
  reasonProcedural: "प्रक्रियेत चूक",
  inboxHeading: (handle, count) => `सूचना इनबॉक्स (${handle}) — ${count} संदेश`,
  inboxEmpty: "या नावासाठी अजून कोणतीही सूचना नाही.",
  rtiOverviewTitle: "RTI नोंदींची माहिती",
  rtiOverviewBody: "फक्त कामाच्या तारखा (अर्ज, वर्ग करणे, उत्तर, अपील) नोंदवल्या जातात —",
  rtiOverviewStrong: "प्रश्न किंवा उत्तराचा मजकूर साठवला जात नाही",
  landOverviewTitle: "जमीन नोंदींची माहिती",
  landOverviewBody:
    "वेगवेगळ्या कार्यालयांची साखळी (नोंदणी → सुरुवात → नोटीस → हरकत → प्रमाणन → अपडेट) दाखवते. एकाच जमिनीची दुहेरी नोंद लगेच पकडते.",
  landTagChain: "जोडलेली प्रक्रिया साखळी",
  landTagConflict: "दुहेरी जमीन नोंद तपासणी",
  lookupTitle: "नोंदीचा इतिहास आणि प्रूफ फाईल",
  lookupSub: "सार्वजनिक लॉगवरून इतिहास पहा किंवा प्रूफ फाईल घेऊन 'तपासा' टॅबवर तपासा.",
  btnGetHistory: "इतिहास पहा",
  btnGetLogProof: "लॉग पुरावा पहा",
  btnGetProofFile: "प्रूफ फाईल घ्या",
  rawJsonToggle: "पूर्ण JSON पहा",

  auditTitle: "ऑडिट खाते (Audit Ledger)",
  auditSubtitle:
    "नोंदी आणि लॉग तपासणाऱ्या स्वतंत्र मॉनिटरची ताजी माहिती. मॉनिटर उपलब्ध नसेल तर स्पष्ट दिसते:",
  auditSubtitleUnavailable: "उपलब्ध नाही — सूचना तपासता येत नाहीत",
  auditRefreshBtn: "मॉनिटर रिफ्रेश करा",
  auditRefreshingBtn: "ताजे करत आहे…",
  rmTitle: "नोंद सुरक्षा मॉनिटर",
  rmSub: "विभागाच्या नोंदींची तुलना सार्वजनिक लॉग, दुहेरी टॅग, जुन्या तारखा आणि 30 दिवस RTI मुदतीशी करतो.",
  lmTitle: "लॉग सुसंगतता मॉनिटर",
  lmSub: "साक्षीदारांच्या सह्या तपासून वेगवेगळ्या लॉग आवृत्त्या आणि उशिरा मिळालेल्या पावत्या पकडतो.",
  monitorNotLoaded: "लोड झाले नाही",
  monitorNotLoadedHint: "ताजी स्थिती पाहण्यासाठी 'मॉनिटर रिफ्रेश करा' दाबा.",
  monitorUnavailableBadge: "उपलब्ध नाही — सूचना तपासता येत नाहीत",
  monitorHealthyBadge: "सुरळीत (0 सूचना)",
  monitorAlertsBadge: (count) => `${count} सूचना`,
  monitorHealthyNote:
    "मॉनिटरकडून नेहमीप्रमाणे उत्तर आले आणि सध्या कोणतीही सूचना नाही. (या डेमोत सर्व सेवा एकाच संगणकावर चालतात.)",
  technicalInfo: "तांत्रिक माहिती",
  whatMonitorsWatchFor: "हे मॉनिटर कशावर लक्ष ठेवतात",
  alertLabels: {
    tampered: "नोंदीत बदल झाला",
    deleted: "नोंद काढून टाकली",
    unlogged: "लॉगवर नोंद नाही",
    backdated: "जुनी तारीख टाकली",
    wrong_hmac_tag: "टॅग जुळला नाही",
    RTI_overdue_30d: "RTI ला 30 दिवसांपेक्षा उशीर",
    RTI_responded_late: "RTI उत्तर उशिरा आले",
    split_view_detected: "लॉगमध्ये वेगवेगळ्या आवृत्त्या",
    receipt_timeout_60s: "पावती उशिरा (>60 सेकंद)",
  },

  aboutTitle: "माहिती आणि खऱ्या मर्यादा",
  aboutSub: "भारत ट्रस्ट लॉग काय तपासतो — आणि काय खात्री देत नाही.",
  aboutCloseAria: "माहिती आणि मर्यादा बंद करा",
  aboutWhatChecksTitle: "ही सिस्टीम काय तपासते",
  aboutWhatChecksBody:
    "प्रूफ फाईलवर विश्वासार्ह डेमो कीच्या सह्या बरोबर आहेत का, ती सार्वजनिक लॉगशी जुळते का आणि किमान दोन स्वतंत्र साक्षीदारांनी तिला मंजुरी दिली आहे का — हे सर्व तुमच्या ब्राउझरमध्ये तपासते.",
  aboutNonGuaranteesTitle: "मर्यादा (कोणती खात्री देत नाही)",
  aboutLimits: [
    {
      title: "एकाच संगणकावरील नमुना डेमो",
      body: "या प्रोटोटाइपमध्ये विभाग, लॉग, साक्षीदार आणि मॉनिटर एकाच संगणकावर वेगळ्या प्रोसेसमध्ये चालतात. प्रत्यक्ष वापरात हे वेगळ्या स्वतंत्र संस्थांनी चालवणे गरजेचे असते.",
    },
    {
      title: "ऑपरेटर आणि साक्षीदारांची मिलीभगत",
      body: "लॉग चालवणारे आणि बहुतांश साक्षीदार एकाच वेळी एकत्र आल्यास, दुसरा कोणी तपासनीस पाहणी करेपर्यंत ते वेगवेगळ्या लोकांना वेगळा इतिहास दाखवू शकतात.",
    },
    {
      title: "दबाव किंवा मिलीभगत करणारे अधिकारी",
      body: "दोन अधिकाऱ्यांच्या सहीमुळे एका खात्याचा गैरवापर रोखला जातो, पण दोन्ही अधिकारी एकत्र आल्यास किंवा त्यांच्यावर दबाव असल्यास ते थांबवता येत नाही.",
    },
    {
      title: "मूळ माहितीची सत्यता",
      body: "नोंद जुळली याचा अर्थ ती जतन केलेल्या तारखेला लॉगवर होती. पण सुरुवातीला भरलेली माहिती प्रत्यक्ष आयुष्यात खरी होती की नाही हे यातून कळत नाही.",
    },
    {
      title: "लॉग सुरू होण्याआधीचे दाखले",
      body: "ट्रॅकिंग सुरू झाल्याच्या तारखेआधी काढलेले दाखले लॉगच्या बाहेर असतात. नंतर जोडलेल्या जुन्या नोंदी वेगळ्या प्रकारे 'उशिरा' किंवा 'जुनी नोंद' म्हणून दिसतात.",
    },
    {
      title: "प्रोटोटाइप टॅग की सूचना",
      body: "जमिनीच्या दुहेरी नोंदी तपासण्यासाठी नमुना HMAC की वापरली आहे. या प्रोटोटाइपमध्ये त्या कीने टॅग एकमेकांशी जोडले जाऊ शकतात.",
    },
  ],
  aboutPrototypeNotice:
    "नमुना प्रोटोटाइप सूचना: हे अधिकृत सरकारी पोर्टल नाही. यात फक्त नमुना माहिती आहे; खरी वैयक्तिक माहिती, सरकारी API किंवा ब्लॉकचेन नाही.",
  aboutRefFootnote: "तांत्रिक संदर्भ नोट (मॉडेल व थ्रेट ID)",

  navMenuToggle: "मेनू",
  navQuickVerify: "लगेच तपासा",
  navSubVerify: "प्रूफ फाईल तपासा",
  navSubManage: "काढा व प्रूफ घ्या",
  navSubAudit: "ताज्या मॉनिटर सूचना",
  noFileYetPrefix: "फाईल नाही का?",
  noFileYetLink: "दाखले टॅबमध्ये नवीन बनवा →",
  bentoBadgeOffline: "100% ब्राउझरमध्ये तपासणी",
  bentoStatZeroCalls: "ऑफलाइन इंटरनेट कॉल",
  bentoStatWitness: "साक्षीदार मंजुरी",
  bentoStatMaxFile: "कमाल फाईल आकार",
  bentoNoPiiOff: "नावे व कागदपत्रे → बाहेर सुरक्षित",
  bentoNoPiiOn: "सील केलेला कोड → सार्वजनिक लॉग",
  bentoRtiTitle: "30 दिवसांची RTI मुदत तपासणी",
  bentoRtiBody: "प्रश्न किंवा उत्तराचा मजकूर न ठेवता उशीर झालेल्या उत्तराची सूचना देते.",
  bentoLangTitle: "English, हिन्दी व मराठी",
  bentoLangBody: "संपूर्ण वेबसाईट लगेच सोप्या भाषेत बदला.",
  step1Issue: "1. दाखला काढा",
  step2Proof: "2. प्रूफ फाईल घ्या",
  step3Verify: "3. ऑफलाइन तपासा",
  filterAll: "सर्व विभाग",
  filterLookup: "इतिहास व प्रूफ",
  btnCopyProof: "JSON कॉपी करा",
  copiedLabel: "कॉपी झाले!",
  btnVerifyNow: "ही प्रूफ फाईल लगेच तपासा →",
  auditSummaryStatus: "देखरेख स्थिती",
  auditSummaryAlerts: "सक्रिय सूचना",
  auditSummaryOnline: "चालू मॉनिटर",
  auditOnlineCountFmt: (online) => `2 पैकी ${online} चालू`,
  auditStatusAttention: "लक्ष देणे गरजेचे",
  auditStatusHealthy: "सुरळीत चालू",

  docTitle: "भारत ट्रस्ट लॉग — ऑफलाइन तपासणी (नमुना डेमो)",
  roleCitizen: "नागरिक तपासनीस",
  roleOfficer: "विभागीय अधिकारी",
  roleAuditor: "स्वतंत्र तपासनीस",
  ariaRoleSwitcher: "कामाची भूमिका निवडा",
  ariaStatusConnected: "लॉग जोडणी: जोडलेले — सेवा उपलब्ध",
  ariaStatusDegraded: "लॉग जोडणी: मर्यादित — बॅकएंड प्रतिसाद नाही",
  ariaStatusOffline: "लॉग जोडणी: ऑफलाइन — फक्त स्थानिक तपासणी",
  ariaUploadBundle: "प्रमाणपत्र प्रूफ बंडल JSON फाईल अपलोड करा",
  ariaAttachDoc: "डायजेस्ट पुन्हा तपासण्यासाठी मूळ फाईल जोडा",
  ariaWalkthroughNext: "पुढचा टप्पा दाखवा",
  ariaWalkthroughPause: "अॅनिमेशन थांबवा",
  ariaWalkthroughPlay: "अॅनिमेशन सुरू करा",
  ariaWalkthroughSteps: "माहितीचे टप्पे",
  ariaWalkthroughStep: (idx, title) => `टप्पा ${idx} दाखवा: ${title}`,
  ariaJudgeWalkthrough: "3 मिनिटांचे डेमो मार्गदर्शन उघडा",
  ariaCloseWalkthrough: "डेमो मार्गदर्शन बंद करा",
  ariaAttackLab: "सँडबॉक्स इनसाइडर अटॅक लॅब नियंत्रणे",
};

export const TRANSLATIONS: Record<Lang, Translations> = {
  en: EN,
  hi: HI,
  mr: MR,
};
