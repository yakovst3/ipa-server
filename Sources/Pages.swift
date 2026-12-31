import Foundation

/// The one page: the IPAs in the folder, an upload button, and an install
/// button per file. Hebrew, right to left, no external assets.
enum Pages {
    static func index(files: [(name: String, size: Int64, modified: Date)], address: String, installs: Bool,
                      caAvailable: Bool, caAddress: String, detail: String) -> String {
        let rows: String
        if files.isEmpty {
            rows = "<p class=\"empty\">אין כאן קובצי IPA עדיין. אפשר להעלות מהמחשב הזה, או להעביר לקבצים ← באייפון שלי ← שרת IPA.</p>"
        } else {
            rows = files.map { file in
                let encoded = file.name.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? file.name
                let manifest = "\(address)install/\(encoded)"
                let manifestEncoded = manifest.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? manifest
                let size = ByteCountFormatter.string(fromByteCount: file.size, countStyle: .file)
                let installButton = installs
                    ? "<a class=\"install\" href=\"itms-services://?action=download-manifest&amp;url=\(manifestEncoded)\">התקן</a>"
                    : ""
                return """
                <div class="row">
                  <div class="meta"><div class="name">\(escape(file.name))</div><div class="sub">\(size)</div></div>
                  <div class="actions">
                    \(installButton)
                    <a class="download" href="files/\(encoded)">הורד</a>
                  </div>
                </div>
                """
            }.joined(separator: "\n")
        }
        return """
        <!doctype html>
        <html lang="he" dir="rtl">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>שרת IPA</title>
        <style>
          :root { color-scheme: light dark; }
          body { font-family: -apple-system, system-ui, sans-serif; margin: 0; padding: 22px 18px 40px; background: #f6f5f2; color: #1c1c1e; }
          h1 { font-size: 26px; margin: 0 0 4px; }
          .sub { color: #6b6b70; margin: 0 0 20px; font-size: 15px; }
          .card { background: #fff; border-radius: 14px; padding: 16px; margin: 0 0 16px; box-shadow: 0 1px 2px rgba(0,0,0,.06); }
          .row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 0; border-bottom: 1px solid #eee; }
          .row:last-child { border-bottom: 0; }
          .name { font-weight: 600; word-break: break-all; }
          .sub { margin: 2px 0 0; font-size: 13px; }
          .actions { display: flex; gap: 8px; flex: none; }
          a.install, a.download { display: inline-block; text-decoration: none; font-size: 15px; font-weight: 600; padding: 10px 18px; border-radius: 12px; }
          a.install { background: #0a6cff; color: #fff; }
          a.download { background: #eef1f6; color: #0a6cff; }
          .empty { color: #6b6b70; font-size: 15px; line-height: 1.5; }
          button { width: 100%; border: 0; border-radius: 14px; background: #0a6cff; color: #fff; font-size: 18px; font-weight: 600; padding: 15px; margin-top: 12px; }
          button:disabled { background: #b9c8e0; }
          #stage { font-size: 14px; color: #6b6b70; margin-top: 10px; min-height: 20px; }
          .hint { color: #6b6b70; font-size: 13px; line-height: 1.5; margin-top: 10px; }
          .warncard { background: #fff6e5; color: #7a5a00; font-size: 14px; line-height: 1.5; }
        </style>
        </head>
        <body>
          <h1>שרת IPA</h1>
          <p class="sub">קבצים מהמכשיר שמריץ את האפליקציה, לרשת המקומית.</p>
          <p class="sub" dir="ltr">\(escape(address)) \(escape(detail))</p>

        \(installs ? "" : "<div class=\"card warncard\">התקנה מהדף דורשת תעודה חתומה על ידי רשות מהימנה, ואין לאפליקציה כזו כרגע. אפשר להוריד את הקובץ ולהתקין אותו ב-altpair.</div>")
        \(caAvailable ? caCard(caAddress) : "")
          <div class="card">
        \(rows)
          </div>

          <div class="card">
            <input type="file" id="file" accept=".ipa,application/octet-stream">
            <button id="go" disabled>העלה למכשיר</button>
            <div id="stage"></div>
            <p class="hint">אפשר גם להעביר קבצים דרך קבצים ← באייפון שלי ← שרת IPA, והם יופיעו כאן.</p>
          </div>

        <script>
        var file = document.getElementById("file"), go = document.getElementById("go"), stage = document.getElementById("stage");
        file.onchange = function () { go.disabled = !file.files.length; };
        go.onclick = function () {
          if (!file.files.length) return;
          var f = file.files[0];
          go.disabled = true; stage.textContent = "מעלה…";
          var x = new XMLHttpRequest();
          x.open("POST", "upload?name=" + encodeURIComponent(f.name), true);
          x.upload.onprogress = function (e) { if (e.lengthComputable) stage.textContent = "מעלה… " + Math.round(e.loaded * 100 / e.total) + "%"; };
          x.onreadystatechange = function () {
            if (x.readyState !== 4) return;
            if (x.status === 200) { stage.textContent = "נשמר. מרענן…"; setTimeout(function () { location.reload(); }, 700); }
            else { stage.textContent = "ההעלאה נכשלה (" + x.status + ")"; go.disabled = false; }
          };
          x.send(f);
        };
        </script>
        </body>
        </html>
        """
    }

    /// The one-tap certificate step. On the plain-HTTP companion it is the
    /// first thing a new device sees; on the secure page it is the same card,
    /// with the plain address as the way out of a certificate warning.
    private static func caCard(_ caAddress: String) -> String {
        let plain = caAddress.isEmpty ? "" : "<p class=\"hint\" dir=\"ltr\"><a href=\"\(caAddress)\">\(escape(caAddress))</a></p>"
        return """
        <div class="card"><div class="name">להפעיל התקנה מהדף</div>
        <p class="hint">במכשיר הזה: התקן את התעודה של השרת, ואז הפעל אמון מלא בהגדרות ← כללי ← אודות ← הגדרות אמון בתעודות. אחר כך ההתקנה תעבוד.</p>
        <a class="install" href="ca.mobileconfig">התקן את התעודה</a>
        \(plain)</div>
        """
    }

    /// The page the plain-HTTP companion serves: only the certificate, plus a
    /// way on to the real page.
    static func caOnly(secureAddress: String, detail: String) -> String {
        """
        <!doctype html>
        <html lang="he" dir="rtl">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>שרת IPA — תעודה</title>
        <style>
          :root { color-scheme: light dark; }
          body { font-family: -apple-system, system-ui, sans-serif; margin: 0; padding: 22px 18px 40px; background: #f6f5f2; color: #1c1c1e; }
          h1 { font-size: 24px; margin: 0 0 6px; }
          .card { background: #fff; border-radius: 14px; padding: 16px; margin: 16px 0; box-shadow: 0 1px 2px rgba(0,0,0,.06); }
          .hint { color: #6b6b70; font-size: 14px; line-height: 1.6; margin: 8px 0 0; }
          a.install { display: inline-block; text-decoration: none; font-size: 16px; font-weight: 600; padding: 12px 20px; border-radius: 12px; background: #0a6cff; color: #fff; }
          a.plain { color: #0a6cff; word-break: break-all; }
        </style>
        </head>
        <body>
          <h1>שרת IPA — תעודת השרת</h1>
          <p class="hint">כדי להתקין IPA מהדף, המכשיר הזה צריך לבטוח בתעודה של השרת. זה צעד חד-פעמי לכל מכשיר.</p>
          <div class="card">
            <a class="install" href="ca.mobileconfig">התקן את התעודה</a>
            <p class="hint">אחרי ההתקנה: הגדרות ← כללי ← אודות ← הגדרות אמון בתעודות, והדלק אמון מלא. ב-iOS 18 ייתכן שצריך הפעלה מחדש של המכשיר.</p>
            <p class="hint">ואז הדף עצמו: <a class="plain" dir="ltr" href="\(escape(secureAddress))">\(escape(secureAddress))</a></p>
            <p class="hint" dir="ltr">\(escape(detail))</p>
          </div>
        </body>
        </html>
        """
    }

    private static func escape(_ text: String) -> String {
        text.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
    }
}
