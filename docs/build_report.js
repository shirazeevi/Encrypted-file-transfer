// Builds the Q2 vulnerability report (Hebrew, RTL) in the format of
// Table 4-2 of "The Art of Software Security Assessment" (course unit 3).
const fs = require("fs");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, WidthType,
  ShadingType, BorderStyle, AlignmentType, HeadingLevel, Footer, PageNumber,
  PageBreak, LevelFormat,
} = require("docx");

const OUT = process.argv[2];
const FONT = "Arial";
const PAGE_CONTENT_WIDTH = 9026; // A4 width minus 1" margins (DXA)
const LABEL_WIDTH = 2400;
const VALUE_WIDTH = PAGE_CONTENT_WIDTH - LABEL_WIDTH;
const GRID = { style: BorderStyle.SINGLE, size: 4, color: "999999" };
const BORDERS = { top: GRID, bottom: GRID, left: GRID, right: GRID };
const LABEL_FILL = "E8EEF5";

// ---------------------------------------------------------------- helpers
// Left-to-right marks (LRM) around English fragments that contain
// punctuation (paths, "C++", NUL escapes) keep them in order inside RTL text.
const LRM = "\u200E";

function ltr(text) {
  return LRM + text + LRM;
}
const LTR_TOKENS = ["..\\..\\Windows\\System32\\x.dll", "'\\0'", "C++", "../"];
// Splits text into runs: Hebrew/mixed text as RTL runs, and every LTR token
// (path, "C++", ...) as its own left-to-right run - inside an RTL run Word
// would lay out its punctuation right-to-left.
function runs(text, opts = {}) {
  const escape = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(LTR_TOKENS.map(escape).join("|"), "g");
  const result = [];
  let last = 0;
  for (const match of text.matchAll(pattern)) {
    if (match.index > last) {
      result.push(new TextRun({ text: text.slice(last, match.index), rightToLeft: true, font: FONT, ...opts }));
    }
    result.push(new TextRun({ text: ltr(match[0]), font: FONT, ...opts }));
    last = match.index + match[0].length;
  }
  if (last < text.length) {
    result.push(new TextRun({ text: text.slice(last), rightToLeft: true, font: FONT, ...opts }));
  }
  return result;
}
function run(text, opts = {}) {
  return new TextRun({ text, rightToLeft: true, font: FONT, ...opts });
}
function para(content, opts = {}) {
  const children = typeof content === "string" ? runs(content) : content;
  return new Paragraph({ bidirectional: true, spacing: { after: 120, line: 300 }, children, ...opts });
}
function heading(text, level) {
  return new Paragraph({
    bidirectional: true, heading: level, spacing: { before: 280, after: 140 },
    children: runs(text, { bold: true }),
  });
}
function bullet(text) {
  return new Paragraph({
    bidirectional: true, numbering: { reference: "bullets", level: 0 },
    spacing: { after: 80, line: 300 }, children: runs(text),
  });
}
function cell(paragraphs, width, fill) {
  return new TableCell({
    width: { size: width, type: WidthType.DXA }, borders: BORDERS,
    shading: fill ? { fill, type: ShadingType.CLEAR, color: "auto" } : undefined,
    margins: { top: 70, bottom: 70, left: 110, right: 110 },
    children: paragraphs,
  });
}
function cellText(lines, opts = {}) {
  return lines.map((line) => new Paragraph({
    bidirectional: true, spacing: { after: 60, line: 276 },
    children: typeof line === "string" ? runs(line, opts) : line,
  }));
}

// ---------------------------------------------------------------- content
const DREAD_LABELS = [
  ["damage", "Damage potential (פוטנציאל נזק)"],
  ["reproducibility", "Reproducibility (יכולת שחזור)"],
  ["exploitability", "Exploitability (קלות ניצול)"],
  ["affectedUsers", "Affected users (משתמשים מושפעים)"],
  ["discoverability", "Discoverability (קלות גילוי)"],
];
function overall(risk) {
  const values = DREAD_LABELS.map(([key]) => risk[key]);
  return (values.reduce((a, b) => a + b, 0) / values.length).toFixed(1);
}

const V = [
  {
    threat: "התקפת אדם-בתווך (MITM) בזמן החלפת המפתחות – החלפת המפתח הציבורי של הלקוח",
    component: "תהליך הרישום והחלפת המפתחות בין הלקוח לשרת",
    module: ["בקשה 826 – שדה Public Key (160 בתים); תשובות 1602 / 1605 – מפתח AES מוצפן.",
      "במימוש: Client::sendPublicKey (Client.cpp), ClientSession._public_key (session.py)."],
    cls: "Key Exchange without Entity Authentication (CWE-322); Channel Accessible by Non-Endpoint (CWE-300)",
    description: [
      "הלקוח שולח את המפתח הציבורי שלו ומקבל בחזרה מפתח AES, אבל בפרוטוקול אין שום דרך לוודא שהצד השני הוא השרת האמיתי: ללקוח אין מפתח ציבורי מוכר מראש של השרת, אין תעודה ואין חתימה על התשובות.",
      "תוקף בעמדת אדם-בתווך (למשל ARP spoofing ברשת מקומית, או נקודת Wi-Fi זדונית) מחליף בבקשה 826 את המפתח הציבורי של הלקוח במפתח שלו. השרת מצפין את מפתח ה-AES במפתח של התוקף; התוקף מפענח אותו, מצפין אותו מחדש במפתח האמיתי של הלקוח ומעביר הלאה. מעכשיו התוקף מחזיק במפתח ה-AES ויכול לקרוא כל קובץ. לחלופין התוקף יכול פשוט להתחזות לשרת ולקבל את הקבצים בעצמו.",
    ],
    result: "אובדן מוחלט של סודיות הקבצים. התוקף יכול גם לשנות קבצים בדרך – לפענח, לשנות, להצפין מחדש ולחשב CRC חדש – בלי שהלקוח או השרת יבחינו.",
    prerequisites: "יכולת ליירט ולשנות תעבורה בין הלקוח לשרת (רשת משותפת, נתב או ספק פרוץ) בזמן הרישום הראשון. אחרי ההחלפה השרת שומר את המפתח של התוקף, ולכן התוקף נשאר בעמדת שליטה גם בהתחברויות הבאות.",
    impact: "חשיפת כל הקבצים שהלקוח מעלה, במערכת שמוצגת למשתמשים כ\"מוצפנת\". פגיעה בסודיות, בפרטיות ובאמון במערכת.",
    remediation: [
      "אימות השרת: הטמעת המפתח הציבורי של השרת בלקוח (Key Pinning) או שימוש בתעודת X.509, וחתימת השרת על תשובות 1602 / 1605.",
      "עדיף להריץ את כל הפרוטוקול מעל TLS 1.3 עם אימות שרת.",
      "רישום ראשוני דרך ערוץ מאומת – למשל קוד הרשמה חד-פעמי שמתקבל מחוץ לפרוטוקול – כדי שאי אפשר יהיה להחליף את מפתח הלקוח.",
    ],
    risk: { damage: 10, reproducibility: 7, exploitability: 5, affectedUsers: 10, discoverability: 6 },
    handled: "לא – חולשה של הפרוטוקול עצמו",
  },
  {
    threat: "התחזות ללקוח קיים בעזרת ה-UUID שלו",
    component: "זיהוי הלקוח בכל הבקשות",
    module: ["שדה Client ID (16 בתים) בכותרת של כל בקשה; בקשות 827, 828, 900, 901, 902.",
      "במימוש: ClientSession._find_client, ClientSession._authenticated_client (session.py)."],
    cls: "Authentication Bypass by Spoofing (CWE-290); Missing Authentication for Critical Function (CWE-306)",
    description: [
      "הזיהוי היחיד של לקוח הוא ה-UUID ושם המשתמש, ושניהם נשלחים גלויים בכל בקשה. אין סיסמה, אין חתימה ואין מנגנון אתגר-תגובה.",
      "מי שהאזין פעם אחת לתעבורה (או ראה את me.info) יכול לשלוח בקשות בשם הלקוח: בקשה 827 גורמת לשרת להנפיק מפתח AES חדש ולשמור אותו במקום המפתח הקודם, ובקשות 900 / 901 / 902 משנות את סטטוס האימות של הקבצים של הקורבן. אם בנוסף התוקף מחזיק במפתח AES (למשל בעזרת חולשה 1), הוא יכול גם להעלות קבצים בשם הקורבן. לפי הפרוטוקול, השרת לא יכול להבחין בין הלקוח האמיתי לבין התוקף.",
    ],
    result: "שינוי נתונים של לקוח אחר (סטטוס Verified, מפתח ה-AES השמור), שיבוש העברות של הקורבן, והעלאת קבצים בשמו.",
    prerequisites: "ידיעת ה-UUID והשם של הקורבן. שניהם עוברים גלויים ברשת, ולכן זמינים לכל מי שמאזין.",
    impact: "אין אחריותיות (Non-Repudiation): אי אפשר לדעת מי באמת העלה קובץ. תוקף יכול להפליל משתמש או לשבש לו את השירות.",
    remediation: [
      "אימות אמיתי של הלקוח: השרת שולח אתגר אקראי (nonce), הלקוח חותם עליו במפתח הפרטי (RSA-PSS), והשרת מאמת את החתימה מול המפתח הציבורי השמור.",
      "קשירת כל בקשה ל-session מאומת – MAC עם מפתח ה-session על כל הודעה.",
    ],
    ours: "השרת מקבל בקשות קובץ ו-CRC רק מלקוח שביצע החלפת מפתחות באותו חיבור TCP, ולכן אי אפשר לשלוח 828 או 900 בשם לקוח אחר בלי מפתח ה-AES שלו. גם LastSeen מתעדכן רק מבקשה שהוכיחה את זהות הלקוח. בקשה 827 עדיין מאפשרת לתוקף לגרום להנפקת מפתח חדש – החולשה בפרוטוקול עצמו נשארת.",
    risk: { damage: 6, reproducibility: 9, exploitability: 8, affectedUsers: 7, discoverability: 8 },
    handled: "חלקית",
  },
  {
    threat: "שינוי תוכן מוצפן ו-Padding Oracle – אין אימות שלמות להצפנה",
    component: "הצפנת הקובץ (AES-CBC) והעברתו לשרת",
    module: ["בקשה 828 – שדה Message Content; ההבדל בין תשובה 1603 לתשובה 1607.",
      "במימוש: AesStreamDecryptor (encryption.py), FileTransfer.finish (transfer.py)."],
    cls: "Missing Support for Integrity Check (CWE-353); Improper Enforcement of Message Integrity During Transmission (CWE-924); Observable Discrepancy (CWE-203)",
    description: [
      "AES-CBC מספק סודיות בלבד ולא שלמות, ובפרוטוקול אין MAC. תוקף שמשנה ביטים בבלוק מוצפן אחד משנה באופן צפוי את הבלוק הבא אחרי הפענוח (Bit-Flipping).",
      "בנוסף, השרת מגיב אחרת כשה-padding שגוי (1607) וכשהוא תקין (1603). זהו \"אורקל\" קלאסי: תוקף שמחזיק בהודעה מוצפנת שולח גרסאות משונות שלה, ולפי תגובת השרת מפענח אותה בית אחר בית – בלי לדעת את המפתח (התקפת Vaudenay). ה-CRC לא מגן מפני זה, כי הוא מחושב על המידע המפוענח והתוקף יכול לחשב אותו מחדש.",
    ],
    result: "פענוח קבצים בלי המפתח, ושינוי התוכן שלהם בלי שהשינוי יתגלה.",
    prerequisites: "יכולת לשנות תעבורה ולראות את תגובות השרת (עמדת אדם-בתווך), ושליחת הרבה הודעות – בסדר גודל של מאות לכל בית.",
    impact: "פגיעה בסודיות ובשלמות הקבצים, גם כשהחלפת המפתחות עצמה לא נפרצה.",
    remediation: [
      "הצפנה מאומתת: AES-256-GCM (או ChaCha20-Poly1305), או Encrypt-then-MAC עם HMAC-SHA256 על ה-IV, ההצפנה והכותרת.",
      "לבדוק את ה-MAC לפני כל פענוח, ולהחזיר הודעת שגיאה אחידה לכל כישלון.",
    ],
    risk: { damage: 8, reproducibility: 6, exploitability: 4, affectedUsers: 8, discoverability: 5 },
    handled: "לא – חולשה של הפרוטוקול עצמו",
  },
  {
    threat: "חשיפת דפוסים בקבצים מוצפנים בגלל IV קבוע",
    component: "ההצפנה הסימטרית",
    module: ["הגדרת הפרוטוקול: \"ה-IV מאופס תמיד\".",
      "במימוש: ZERO_IV ב-encryption.py וב-Encryption.cpp."],
    cls: "Generation of Predictable IV with CBC Mode (CWE-329)",
    description: [
      "ב-CBC עם IV קבוע, אותו מפתח ואותה התחלה של קובץ נותנים תמיד אותה התחלה מוצפנת. כשקובץ נשלח שוב אחרי 901 באותו session, ההצפנה זהה לחלוטין לשליחה הקודמת.",
      "צופה ברשת יכול לזהות ששני קבצים מתחילים באותו תוכן (למשל אותה כותרת קובץ, או אותו מסמך עם שינוי בסוף), או שאותו קובץ נשלח שוב – בלי לפענח דבר. IV צפוי גם מקל על התקפות Chosen-Plaintext.",
    ],
    result: "דליפת מידע על תוכן הקבצים – זהות קבצים ותחילית משותפת – בלי לפענח אותם.",
    prerequisites: "האזנה לתעבורה, וקבצים שנשלחים באותו מפתח AES.",
    impact: "פגיעה בפרטיות – למשל זיהוי שמשתמש העלה מסמך מסוים וידוע.",
    remediation: [
      "IV אקראי של 16 בתים (מ-CSPRNG) לכל קובץ, שנשלח בגלוי לפני ההצפנה.",
      "עם AES-GCM: nonce ייחודי לכל הודעה – לעולם לא לחזור על nonce עם אותו מפתח.",
    ],
    risk: { damage: 4, reproducibility: 9, exploitability: 6, affectedUsers: 6, discoverability: 7 },
    handled: "לא – נדרש בהגדרת המטלה",
  },
  {
    threat: "עקיפת בדיקת השלמות ודליפת מידע דרך ה-CRC",
    component: "אימות קבלת הקובץ (CRC)",
    module: ["תשובה 1603 – שדה Cksum; בקשות 900, 901, 902.",
      "במימוש: checksum.py, Checksum.cpp."],
    cls: "Use of Weak Hash (CWE-328); Improper Validation of Integrity Check Value (CWE-354)",
    description: [
      "cksum הוא CRC-32 – פונקציה לינארית שנועדה לגלות שגיאות אקראיות, לא שינוי מכוון. קל למצוא שינוי בקובץ ששומר על אותו CRC (מספיק לשנות ארבעה בתים מחושבים). לכן CRC תואם לא מוכיח שהקובץ לא שונה.",
      "בנוסף, ה-CRC של המידע המקורי נשלח בגלוי בתשובה 1603. מאזין יכול לבדוק ניחוש – \"האם זה הקובץ X?\" – על ידי חישוב ה-CRC של הקובץ המנוחש (Confirmation Attack), ומקבל 32 ביט מידע על התוכן.",
    ],
    result: "התוקף משנה קבצים כך שהלקוח מאשר אותם כתקינים (900). בנוסף – דליפת מידע על התוכן.",
    prerequisites: "יכולת לשנות תעבורה (לעקיפת הבדיקה), או האזנה בלבד (לדליפת המידע).",
    impact: "הלקוח ומפעיל השרת סומכים על קובץ שנפגע, והשדה Verified במסד הנתונים מטעה.",
    remediation: [
      "להחליף את ה-CRC ב-HMAC-SHA256 עם מפתח ה-session, או להסתמך על התג של AES-GCM.",
      "לא לשלוח גיבוב של התוכן בגלוי – רק אישור קבלה, או HMAC בתוך ערוץ מוצפן.",
    ],
    risk: { damage: 6, reproducibility: 8, exploitability: 6, affectedUsers: 8, discoverability: 6 },
    handled: "לא – נדרש בהגדרת המטלה",
  },
  {
    threat: "שליחה חוזרת של הודעות שהוקלטו (Replay)",
    component: "כל ההודעות בפרוטוקול",
    module: ["כל הבקשות – אין שדה nonce, מספר רצף או חותמת זמן."],
    cls: "Authentication Bypass by Capture-Replay (CWE-294)",
    description: [
      "ההודעות לא כוללות שום רכיב ייחודי. תוקף שהקליט session יכול לשלוח שוב בקשות 827, 900 או 902 ולגרום לשרת לבצע אותן שוב: לסמן קובץ כמאומת (900) או כנכשל (902), או להנפיק מפתח AES חדש (827).",
      "כשמפתח ה-AES נשמר ומשמש שוב, גם שידור חוזר של חבילות 828 שהוקלטו \"מעלה\" שוב קובץ ישן ומחליף גרסה חדשה יותר (Rollback).",
    ],
    result: "שינוי מצב בשרת בלי לדעת שום מפתח, והחזרת קבצים לגרסה ישנה.",
    prerequisites: "הקלטת תעבורה (האזנה בלבד) ויכולת לשלוח הודעות לשרת.",
    impact: "פגיעה בשלמות הנתונים ובאמינות הסימון Verified.",
    remediation: [
      "מספר רצף לכל הודעה ו-nonce לכל session, מוגנים ב-MAC. השרת דוחה מספר רצף שכבר קיבל.",
      "TLS מספק הגנה זו באופן מובנה.",
    ],
    ours: "בקשות 828 ו-900 מתקבלות רק אחרי החלפת מפתחות באותו חיבור, ובכל חיבור נוצר מפתח AES חדש. לכן שידור חוזר של חבילות 828 מחיבור קודם נכשל בפענוח. שידור חוזר של 827, ושידור חוזר בתוך אותו חיבור, עדיין אפשריים.",
    risk: { damage: 5, reproducibility: 8, exploitability: 6, affectedUsers: 6, discoverability: 5 },
    handled: "חלקית",
  },
  {
    threat: "פענוח עתידי של תעבורה מוקלטת – מפתח RSA חלש ואין Forward Secrecy",
    component: "החלפת המפתחות",
    module: ["RSA של 1024 ביט (Public Key של 160 בתים); תשובות 1602 / 1605."],
    cls: "Inadequate Encryption Strength (CWE-326); Use of a Broken or Risky Cryptographic Algorithm (CWE-327)",
    description: [
      "RSA-1024 שקול לכ-80 ביט אבטחה, ו-NIST אסר את השימוש בו כבר ב-2013 (SP 800-131A).",
      "חמור מזה – אין Forward Secrecy: מפתח ה-AES של כל session מוצפן ישירות במפתח הציבורי הקבוע של הלקוח. מי שמקליט היום את התעבורה ומשיג בעתיד את המפתח הפרטי – בפריצה למחשב, בגניבת priv.key (חולשה 9) או בשבירת RSA-1024 – מפענח את כל ה-sessions הקודמים: קודם את מפתחות ה-AES, ואחר כך את הקבצים.",
    ],
    result: "חשיפת כל ההיסטוריה של הקבצים שהלקוח העלה.",
    prerequisites: "הקלטת תעבורה, ושבירה או גניבה של המפתח הפרטי בעתיד.",
    impact: "נזק לטווח ארוך: מידע רגיש מהיום נחשף בעוד שנים.",
    remediation: [
      "RSA של 3072 ביט לפחות.",
      "עדיף: החלפת מפתחות זמנית (ECDHE, למשל X25519) שחתומה במפתח הזהות – כך שגניבת המפתח הקבוע לא חושפת sessions קודמים. TLS 1.3 מספק זאת.",
    ],
    risk: { damage: 9, reproducibility: 5, exploitability: 3, affectedUsers: 10, discoverability: 7 },
    handled: "לא – נדרש בהגדרת המטלה",
  },
  {
    threat: "דליפת מידע מהכותרות ומהשדות הגלויים",
    component: "מבנה ההודעות",
    module: ["כותרות הבקשות והתשובות; השדות Name, File Name, Content Size, Orig File Size, Client ID."],
    cls: "Cleartext Transmission of Sensitive Information (CWE-319)",
    description: [
      "רק תוכן הקובץ מוצפן. שם המשתמש, ה-UUID, שמות הקבצים (למשל salary_2026.xlsx), הגדלים המדויקים ומבנה ההודעות עוברים גלויים.",
      "מאזין לומד מי משתמש במערכת, מתי, אילו קבצים ובאיזה גודל – בלי לפענח דבר. ה-UUID והשם שנחשפים הם גם בדיוק מה שצריך כדי לנצל את חולשה 2.",
    ],
    result: "חשיפת מטא-דאטה, ומידע שמקל על התקפות אחרות.",
    prerequisites: "האזנה פסיבית בלבד.",
    impact: "פגיעה בפרטיות. לפעמים שם הקובץ לבדו כבר רגיש.",
    remediation: [
      "הצפנת כל הערוץ (TLS 1.3), או לפחות העברת שם הקובץ בתוך החלק המוצפן.",
      "ריפוד (padding) של הגדלים, אם גם הגודל עצמו רגיש.",
    ],
    risk: { damage: 4, reproducibility: 9, exploitability: 8, affectedUsers: 8, discoverability: 8 },
    handled: "לא – חולשה של הפרוטוקול עצמו",
  },
  {
    threat: "גניבת המפתח הפרטי מהמחשב של הלקוח",
    component: "אחסון מקומי בלקוח",
    module: ["me.info (שורה 3) ו-priv.key.", "במימוש: saveIdentity (Identity.cpp)."],
    cls: "Cleartext Storage of Sensitive Information (CWE-312); Insufficiently Protected Credentials (CWE-522)",
    description: [
      "הפרוטוקול מחייב לשמור את המפתח הפרטי ב-Base64 בקובץ טקסט – ולמעשה בשני קבצים. כל תוכנה או משתמש עם הרשאת קריאה לתיקייה (נוזקה, משתמש אחר באותו מחשב, גיבוי שדלף) מקבל את המפתח.",
      "עם המפתח מקבלים את הזהות המלאה של הלקוח: התחברות חוזרת בשמו, ופענוח של מפתחות AES מתעבורה שהוקלטה (בשילוב עם חולשה 7).",
    ],
    result: "התחזות מלאה ללקוח ופענוח תעבורה מוקלטת.",
    prerequisites: "הרשאת קריאה לתיקיית הלקוח.",
    impact: "פריצה למחשב אחד חושפת את כל הקבצים של אותו לקוח.",
    remediation: [
      "הצפנת המפתח במנוחה: Windows DPAPI (CryptProtectData), או PKCS#8 מוצפן בסיסמה.",
      "קובץ אחד בלבד, עם הרשאות שמוגבלות למשתמש עצמו.",
    ],
    risk: { damage: 8, reproducibility: 7, exploitability: 6, affectedUsers: 3, discoverability: 6 },
    handled: "לא – נדרש בהגדרת המטלה",
  },
  {
    threat: "חשיפת כל הקבצים בעקבות פריצה לשרת או דליפה של מסד הנתונים",
    component: "האחסון בשרת",
    module: ["טבלת clients – עמודת AESKey בקובץ defensive.db; תיקיית received_files.",
      "במימוש: database.py, transfer.py."],
    cls: "Cleartext Storage of Sensitive Information (CWE-312); Storage of Sensitive Data in a Mechanism without Access Control (CWE-922)",
    description: [
      "לפי הדרישה, השרת שומר את מפתח ה-AES של כל לקוח במסד הנתונים בלי הצפנה, ושומר את הקבצים אחרי פענוח.",
      "גיבוי של defensive.db, קובץ שהועתק בטעות או פריצה לשרת חושפים את כל הקבצים – וגם את המפתחות שבעזרתם אפשר לפענח הקלטות של העברות. שמירת מפתח ה-session אחרי סיום ההעברה גם אינה נחוצה לתפקוד המערכת.",
    ],
    result: "חשיפה של המידע של כל המשתמשים בבת אחת.",
    prerequisites: "גישה לקבצי השרת – פריצה, גיבוי או עובד מבפנים.",
    impact: "דליפה בהיקף מלא – התרחיש החמור ביותר עבור המערכת.",
    remediation: [
      "לא לשמור מפתחות session אחרי השימוש, או להצפין אותם במפתח שמור ב-HSM או ב-DPAPI.",
      "הצפנת הקבצים במנוחה, והרשאות קבצים מינימליות לתהליך השרת.",
    ],
    risk: { damage: 10, reproducibility: 6, exploitability: 5, affectedUsers: 10, discoverability: 5 },
    handled: "לא – נדרש בהגדרת המטלה",
  },
  {
    threat: "הצפת רישומים, תפיסת שמות וגילוי שמות משתמשים",
    component: "הרישום (בקשה 825)",
    module: ["בקשה 825; ההבדל בין תשובה 1600 לתשובה 1601."],
    cls: "Improper Control of Interaction Frequency (CWE-799); Observable Response Discrepancy (CWE-204)",
    description: [
      "כל אחד יכול להירשם, בלי שום הגבלה. ההבדל בין 1601 (\"השם קיים\") ל-1600 מאפשר לבדוק אם שם מסוים רשום (User Enumeration).",
      "תוקף יכול לרשום מראש שמות של משתמשים אמיתיים (Squatting) כך שהם לא יוכלו להירשם בשמם, או למלא את מסד הנתונים במיליוני רשומות.",
    ],
    result: "מניעת שירות מלקוחות לגיטימיים, מילוי הדיסק וחשיפת רשימת המשתמשים.",
    prerequisites: "חיבור רשת לשרת בלבד.",
    impact: "משתמשים לא יכולים להירשם בשמם, והשרת נמצא תחת עומס.",
    remediation: [
      "הגבלת קצב רישומים לכל כתובת IP, ומגבלה על מספר הלקוחות.",
      "רישום מותנה בהזמנה או בקוד, והודעת שגיאה אחידה.",
    ],
    risk: { damage: 3, reproducibility: 9, exploitability: 9, affectedUsers: 5, discoverability: 7 },
    handled: "לא – חולשה של הפרוטוקול עצמו",
  },
  {
    threat: "התשת משאבי השרת (Denial of Service)",
    component: "קריאת ההודעות בשרת",
    module: ["שדה Payload size (4 בתים) בכותרת; השדות Content Size ו-Total packets בבקשה 828.",
      "במימוש: ClientSession._read_payload, _stream_content (session.py); server.py."],
    cls: "Allocation of Resources Without Limits or Throttling (CWE-770); Uncontrolled Resource Consumption (CWE-400)",
    description: [
      "הפרוטוקול מאפשר כותרת שמצהירה על תוכן של עד 4GB, וקובץ של עד 4GB ב-65,535 חבילות – בלי שום מגבלה. שרת שמקצה זיכרון לפי השדה הזה יקרוס או ייתקע.",
      "גם פתיחה של הרבה חיבורים בלי לשלוח בהם כלום (Slowloris) תוקעת שרת שלא מגביל זמנים ומספר חיבורים.",
    ],
    result: "קריסה של השרת, או חוסר זמינות לכל הלקוחות.",
    prerequisites: "חיבור רשת בלבד – לא נדרשת שום זהות.",
    impact: "השירות לא זמין.",
    remediation: [
      "להגדיר בפרוטוקול גדלים מקסימליים.",
      "לבדוק את הגודל לפני כל הקצאה, ולקרוא את התוכן בזרם (Streaming).",
      "timeout לכל חיבור, ומגבלה על מספר החיבורים.",
    ],
    ours: "מומש. הגודל נבדק לפני הקריאה; תוכן הקובץ נכתב לדיסק בחלקים (חוצץ של 1MB לכל היותר); timeout של 60 שניות לחיבור; ועד 64 חיבורים בו-זמנית. בדיקות אוטומטיות שולחות כותרת שמצהירה על 4GB, ופותחות חיבור \"רדום\".",
    risk: { damage: 6, reproducibility: 8, exploitability: 8, affectedUsers: 10, discoverability: 6 },
    handled: "כן",
  },
  {
    threat: "כתיבת קבצים מחוץ לתיקיית האחסון (Path Traversal)",
    component: "שמירת הקבצים בשרת",
    module: ["שדה File Name (255 בתים) בבקשה 828.", "במימוש: safe_file_name (transfer.py)."],
    cls: "Path Traversal (CWE-22); Improper Handling of Windows Device Names (CWE-67)",
    description: [
      "הפרוטוקול לא מגדיר אילו תווים מותרים בשם קובץ. שרת שבונה את הנתיב ישירות מהשם שהתקבל יקבל שם כמו ..\\..\\Windows\\System32\\x.dll או נתיב מוחלט לתיקיית ההפעלה האוטומטית, ויכתוב לשם – כולל דריסה של קבצי מערכת או הרצת קוד בהפעלה הבאה.",
      "שמות התקנים שמורים של Windows, כמו CON או NUL, גורמים לשגיאות ולהתנהגות לא צפויה.",
    ],
    result: "דריסת קבצים בשרת, ועד הרצת קוד של התוקף.",
    prerequisites: "לקוח רשום – וכל אחד יכול להירשם (חולשה 11).",
    impact: "השתלטות על השרת.",
    remediation: [
      "להגדיר בפרוטוקול סט תווים מותר לשמות קבצים.",
      "בשרת: לקחת רק את שם הבסיס, לדחות תווים אסורים ושמות שמורים, ולשמור בתיקייה נפרדת לכל לקוח – או לשמור את הקובץ בשם שהשרת יוצר (למשל UUID), ואת השם המקורי רק במסד הנתונים.",
    ],
    ours: "מומש. הפונקציה safe_file_name משאירה רק את שם הבסיס, דוחה תווים ש-Windows אוסר ושמות שמורים, ובודקת שהנתיב נכנס בעמודת PathName. לכל לקוח יש תיקייה משלו. בדיקות אוטומטיות מנסות ../, נתיב מוחלט, CON ותווים אסורים.",
    risk: { damage: 10, reproducibility: 9, exploitability: 7, affectedUsers: 10, discoverability: 7 },
    handled: "כן",
  },
  {
    threat: "קריאה מעבר לגבולות הזיכרון בגלל מחרוזות בלי תו סיום",
    component: "פענוח שדות המחרוזת (Name, File Name)",
    module: ["שדות של 255 בתים \"כולל תו מסיים\".",
      "במימוש: decode_string (protocol.py), decodeString (Protocol.cpp)."],
    cls: "Improper Null Termination (CWE-170); Buffer Over-read (CWE-126); Improper Output Neutralization for Logs (CWE-117)",
    description: [
      "הפרוטוקול דורש שבשדה יהיה תו סיום ('\\0'), אבל לא מגדיר מה לעשות כשאין. מימוש ב-C או ב-C++ שמתייחס לשדה כמחרוזת C (strcpy, strlen) ימשיך לקרוא מעבר ל-255 הבתים עד שימצא אפס – דליפת זיכרון (בדומה ל-Heartbleed) או קריסה.",
      "בנוסף, אין הגדרה לגבי תווים לא מודפסים: שם משתמש שמכיל ירידת שורה יכול לזייף שורות בלוג של השרת.",
    ],
    result: "דליפת מידע מהזיכרון, קריסה וזיוף לוגים.",
    prerequisites: "חיבור לשרת בלבד.",
    impact: "חשיפת מידע של משתמשים אחרים מזיכרון השרת, או השבתה שלו.",
    remediation: [
      "לבדוק תמיד שיש '\\0' בתוך גבולות השדה, ולבנות את המחרוזת לפי אורך מפורש – לא בעזרת פונקציות C.",
      "לאפשר רק ASCII מודפס.",
    ],
    ours: "מומש בשני הצדדים: שדה בלי תו סיום, שדה ריק ותווים לא מודפסים נדחים (תשובה 1607). יש בדיקות יחידה בפייתון וב-C++.",
    risk: { damage: 7, reproducibility: 8, exploitability: 6, affectedUsers: 10, discoverability: 6 },
    handled: "כן",
  },
  {
    threat: "חוסר עקביות בשדות הגודל וגלישת מספרים שלמים",
    component: "הרכבת הקובץ מחבילות 828",
    module: ["השדות Payload size, Content Size, Orig File Size, Packet number ו-Total packets.",
      "במימוש: FileTransfer (transfer.py), ClientSession._receive_file_packet (session.py)."],
    cls: "Integer Overflow or Wraparound (CWE-190); Improper Validation of Specified Quantity in Input (CWE-1284); Out-of-bounds Write (CWE-787)",
    description: [
      "יש כמה שדות גודל שתלויים זה בזה, והפרוטוקול לא מגדיר את הקשר ביניהם. מימוש שמחסיר Payload size פחות 267 בלי בדיקה (ומקבל מספר שלילי, שהופך למספר עצום כ-unsigned), שמחשב היסט כמספר החבילה כפול גודל חבילה, או שמקצה חוצץ לפי Content Size וכותב לפי Payload size – חשוף לכתיבה מחוץ לגבולות.",
      "חבילה מספר 0, חבילה 3 מתוך 2, או Content Size שלא מתאים לגודל המקורי עם ה-padding – כולם חוקיים מבחינת פורמט ההודעה.",
    ],
    result: "השחתת זיכרון (במימוש C++) שעלולה להוביל להרצת קוד, והשחתת קבצים.",
    prerequisites: "לקוח רשום.",
    impact: "השתלטות על השרת או השבתה שלו.",
    remediation: [
      "להגדיר בפרוטוקול את היחסים בין השדות: חבילות לפי הסדר החל מ-1, וגודל מוצפן שמחושב מהגודל המקורי.",
      "בשרת: לבדוק כל שדה מול האחרים לפני שמשתמשים בו, ולעבוד עם טיפוסים רחבים מספיק.",
    ],
    ours: "מומש. גודל התוכן נבדק מול 267 לפני החיסור; Content Size חייב להתאים לגודל המקורי עם padding של AES-CBC; החבילות חייבות להגיע לפי הסדר ועם אותם פרטים; וסך התוכן לא יכול לעבור את Content Size. יש בדיקה אוטומטית לכל מקרה.",
    risk: { damage: 8, reproducibility: 7, exploitability: 5, affectedUsers: 10, discoverability: 5 },
    handled: "כן",
  },
];

// ---------------------------------------------------------------- tables
function vulnerabilityTable(v) {
  const rows = [
    ["Threat (איום)", [v.threat], true],
    ["Affected component (רכיב מושפע)", [v.component]],
    ["Module details (פרטי המודול)", v.module],
    ["Vulnerability class (סוג החולשה)", v.cls.split("; ").map((part) => [new TextRun({
      text: ltr(part), font: FONT })])],
    ["Description (תיאור)", v.description],
    ["Result (תוצאה)", [v.result]],
    ["Prerequisites (תנאים מקדימים)", [v.prerequisites]],
    ["Business impact (השפעה עסקית)", [v.impact]],
    ["Proposed remediation (תיקון מוצע)",
      [...v.remediation, ...(v.ours ? [[run("במימוש שלנו: ", { bold: true }), ...runs(v.ours)]] : [])]],
    ["Risk (סיכון)", [
      ...DREAD_LABELS.map(([key, label]) => `${label}: ${v.risk[key]}`),
      [run(`Overall (ציון כולל): ${overall(v.risk)}`, { bold: true })],
    ]],
  ];
  return new Table({
    width: { size: PAGE_CONTENT_WIDTH, type: WidthType.DXA },
    columnWidths: [LABEL_WIDTH, VALUE_WIDTH],
    visuallyRightToLeft: true,
    rows: rows.map(([label, lines, bold]) => new TableRow({
      cantSplit: true,
      children: [
        cell(cellText([label], { bold: true }), LABEL_WIDTH, LABEL_FILL),
        cell(cellText(lines, bold ? { bold: true } : {}), VALUE_WIDTH),
      ],
    })),
  });
}

function summaryTable() {
  const widths = [600, 4226, 1500, 1100, 1600];
  const header = ["#", "איום", "CWE עיקרי", "Overall", "מטופל במימוש"];
  const row = (values, isHeader) => new TableRow({
    tableHeader: isHeader,
    children: values.map((value, i) => cell(
      cellText([String(value)], isHeader ? { bold: true } : {}), widths[i],
      isHeader ? LABEL_FILL : undefined)),
  });
  return new Table({
    width: { size: PAGE_CONTENT_WIDTH, type: WidthType.DXA },
    columnWidths: widths, visuallyRightToLeft: true,
    rows: [row(header, true), ...V.map((v, i) => row(
      [i + 1, v.threat, v.cls.match(/CWE-\d+/)[0], overall(v.risk), v.handled], false))],
  });
}

// ---------------------------------------------------------------- document
const body = [
  new Paragraph({ bidirectional: true, alignment: AlignmentType.CENTER, spacing: { after: 120 },
    children: [run("מטלה 06 – שאלה 2", { bold: true, size: 36 })] }),
  new Paragraph({ bidirectional: true, alignment: AlignmentType.CENTER, spacing: { after: 120 },
    children: [run("ניתוח חולשות בפרוטוקול להעברת קבצים מוצפנת", { bold: true, size: 30 })] }),
  new Paragraph({ bidirectional: true, alignment: AlignmentType.CENTER, spacing: { after: 360 },
    children: [run("תכנות מערכות דפנסיבי (20937) – סמסטר 2026ג", { size: 24 })] }),
  new Paragraph({ bidirectional: true, alignment: AlignmentType.CENTER, spacing: { after: 480 },
    children: [run("שם: ______________________     ת.ז.: ______________________", { size: 24 })] }),

  heading("1. מבוא", HeadingLevel.HEADING_1),
  para("בשאלה 1 מומשה מערכת שרת-לקוח להעברת קבצים מוצפנת: הלקוח (C++) נרשם לשרת (Python), מחליף איתו מפתחות – מפתח ציבורי RSA של הלקוח ומפתח AES שהשרת מייצר – ושולח קובץ מוצפן ב-AES-CBC. בסוף ההעברה שני הצדדים משווים CRC (cksum), ובמקרה של אי-התאמה הקובץ נשלח שוב עד שלוש פעמים."),
  para("מסמך זה מנתח את הפרוטוקול כפי שהוגדר במטלה, ומפרט חולשות אבטחה, התקפות אפשריות והצעות לתיקון. הניתוח מתייחס לפרוטוקול עצמו – כלומר לחולשות שקיימות בכל מימוש שעומד בהגדרה – וכן לחולשות שהפרוטוקול מזמין במימוש לא זהיר. לכל חולשה מצוין גם אם וכיצד המימוש שלנו מתמודד איתה."),
  para("הנחות לגבי התוקף:"),
  bullet("תוקף ברשת: יכול להאזין לתעבורה, ליירט אותה, לשנות אותה ולהזריק הודעות (מודל Dolev-Yao)."),
  bullet("לקוח זדוני: כל אחד יכול להירשם ולשלוח לשרת הודעות שאינן תקינות."),
  bullet("גישה לקבצים: תוקף שהשיג הרשאת קריאה לקבצים של הלקוח או של השרת (נוזקה, גיבוי שדלף)."),

  heading("2. שיטת הניתוח", HeadingLevel.HEADING_1),
  para("עברנו על כל אחת מהזרימות בפרוטוקול – רישום, החלפת מפתחות, התחברות חוזרת, העברת הקובץ, אימות ה-CRC ואחסון הנתונים – ולכל הודעה ולכל שדה שאלנו: מה תוקף יכול ללמוד ממנו (סודיות), לשנות בו (שלמות), לזייף (אימות זהות), או לנצל כדי להשבית את השירות (זמינות)."),
  para("כל חולשה סווגה לפי קטלוג Common Weakness Enumeration ‏(CWE) שמוצג ביחידה 3, ומתוארת בטבלה בפורמט של מסמך החולשות מהספר The Art of Software Security Assessment (טבלה 4-2)."),
  para("הסיכון דורג בשיטת DREAD, כמו בטבלה בספר: לכל אחד מחמשת המדדים – פוטנציאל נזק, יכולת שחזור, קלות ניצול, משתמשים מושפעים וקלות גילוי – ניתן ציון בין 1 ל-10, והציון הכולל (Overall) הוא הממוצע שלהם. הדירוג מתייחס לפרוטוקול כפי שהוגדר, לפני ההגנות שהוספנו במימוש."),

  heading("3. טבלת סיכום", HeadingLevel.HEADING_1),
  summaryTable(),
  para(""),
  para("\"מטופל במימוש\": כן – המימוש שלנו חוסם את ההתקפה. חלקית – המימוש מצמצם אותה, אבל החולשה בפרוטוקול נשארת. לא – החולשה נובעת מהגדרת הפרוטוקול או מדרישה מפורשת של המטלה (למשל IV מאופס, RSA-1024 או שמירת מפתח ה-AES במסד הנתונים), ולכן לא שונתה."),

  new Paragraph({ children: [new PageBreak()] }),
  heading("4. פירוט החולשות", HeadingLevel.HEADING_1),
];

V.forEach((v, i) => {
  body.push(heading(`4.${i + 1}  ${v.threat}`, HeadingLevel.HEADING_2));
  body.push(vulnerabilityTable(v));
  body.push(para(""));
});

body.push(
  new Paragraph({ children: [new PageBreak()] }),
  heading("5. המלצות לפרוטוקול מתוקן", HeadingLevel.HEADING_1),
  para("רוב החולשות נובעות מכך שהפרוטוקול בונה בעצמו מנגנוני הצפנה ואימות, במקום להשתמש במנגנון מוכח. ההמלצות לפי סדר עדיפות:"),
  bullet("להריץ את כל הפרוטוקול מעל TLS 1.3 עם אימות שרת. זה סוגר בבת אחת את חולשות 1, 3, 4, 6, 7 ו-8: אימות שרת, הצפנה מאומתת, nonce ייחודי, הגנה מפני שידור חוזר, Forward Secrecy והצפנה של כל הכותרות."),
  bullet("אימות הלקוח בחתימה על אתגר אקראי במפתח הפרטי, במקום ה-UUID והשם בלבד (חולשה 2)."),
  bullet("אם TLS אינו אפשרי: AES-256-GCM עם nonce ייחודי לכל הודעה, ו-HMAC-SHA256 או התג של GCM במקום ה-CRC (חולשות 3, 4, 5)."),
  bullet("להחליף את RSA-1024 ב-RSA-3072, או בהחלפת מפתחות ECDHE חתומה (חולשה 7)."),
  bullet("להגדיר בפרוטוקול גדלים מקסימליים, סט תווים מותר ויחסים מחייבים בין שדות הגודל (חולשות 12–15)."),
  bullet("להגן על מפתחות במנוחה: המפתח הפרטי בלקוח מוצפן ב-DPAPI, ומפתחות session לא נשמרים בשרת (חולשות 9, 10)."),
  bullet("הגבלת קצב רישומים והודעות שגיאה אחידות (חולשה 11)."),

  heading("6. סיכום", HeadingLevel.HEADING_1),
  para(`במסמך זוהו ${V.length} חולשות. החמורות שבהן נוגעות לאימות זהות: אין אימות של השרת, ולכן התקפת אדם-בתווך חושפת את כל הקבצים; ואין אימות של הלקוח, ולכן מספיק לדעת UUID כדי להתחזות. אחריהן באות חולשות קריפטוגרפיות – הצפנה ללא אימות שלמות, IV קבוע, CRC במקום MAC ו-RSA-1024 ללא Forward Secrecy – ואחסון לא מוגן של מפתחות.`),
  para("חלק מהחולשות שהפרוטוקול מזמין במימוש לא זהיר – Path Traversal, התשת משאבים, מחרוזות בלי תו סיום וחוסר עקביות בשדות הגודל – טופלו במימוש שלנו, ויש להן בדיקות אוטומטיות. החולשות שנובעות מהגדרת הפרוטוקול עצמו אינן ניתנות לתיקון בלי לשנות אותו, ולכן מוצע עבורן פרוטוקול מתוקן בסעיף 5."),
);

const doc = new Document({
  creator: "Maman 06",
  title: "ניתוח חולשות בפרוטוקול",
  styles: {
    default: { document: { run: { font: FONT, size: 22, sizeComplexScript: 22 } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 30, sizeComplexScript: 30, bold: true, boldComplexScript: true, color: "1F3864", font: FONT },
        paragraph: { spacing: { before: 280, after: 140 }, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 24, sizeComplexScript: 24, bold: true, boldComplexScript: true, color: "2E5597", font: FONT },
        paragraph: { spacing: { before: 240, after: 120 }, outlineLevel: 1, keepNext: true } },
    ],
  },
  numbering: { config: [{ reference: "bullets", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•",
    alignment: AlignmentType.RIGHT, style: { paragraph: { indent: { right: 540, hanging: 270 } } } }] }] },
  sections: [{
    properties: { page: { margin: { top: 1440, bottom: 1440, left: 1440, right: 1440 } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
      children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 18 })] })] }) },
    children: body,
  }],
});

Packer.toBuffer(doc).then((buffer) => {
  fs.writeFileSync(OUT, buffer);
  console.log("written", OUT, buffer.length, "bytes;", V.length, "vulnerabilities");
  V.forEach((v, i) => console.log(`${i + 1}. ${overall(v.risk)}  ${v.cls.match(/CWE-\d+/)[0]}`));
});
