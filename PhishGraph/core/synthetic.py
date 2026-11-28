"""SAFE SYNTHETIC DATA GENERATORS.

*** Everything produced here is INVENTED by a script. ***
It contains no real malware, no real phishing sites and no real user data.
Domains use made-up names. Behaviour sessions are plain Python dictionaries (text only).

Because the data is invented, metrics measured on it are DEMONSTRATION results only. They show that the
pipeline works. They do NOT show how good the models would be on real-world data. The metrics files and the
dashboard label this clearly ("data_source": "synthetic").

To get real results, use data/raw with PhishTank + Tranco (see README) and an authorised lab dataset.
"""
import random
import string

BENIGN_NAMES = ["greenfield", "bluepine", "northwind", "oakridge", "sunrise", "lakeview", "riverbend",
                "maplewood", "stonebridge", "silverline", "brightpath", "cloudyard", "eastgate", "harborview",
                "pinecrest", "quickmart", "datasmith", "codeforge", "learnhub", "photoplaza", "travelnest",
                "bookbarn", "fitnessfirst", "citylibrary", "healthline", "newsdaily", "sportzone", "musicbox"]
BENIGN_TLDS = ["com", "org", "net", "edu", "in", "co.uk", "io"]
BENIGN_PATHS = ["", "/", "/about", "/products/shoes", "/blog/2024/how-to-cook", "/contact", "/news/today",
                "/search?q=laptops", "/docs/getting-started", "/category/books?page=2", "/login", "/account"]
PHISH_BRANDS = ["paypal", "microsoft", "amazon", "netflix", "apple", "google", "hdfc", "icici", "dropbox", "outlook"]
PHISH_TLDS = ["xyz", "top", "tk", "click", "link", "icu", "cyou", "work", "com", "net"]
PHISH_WORDS = ["secure", "login", "verify", "update", "account", "confirm", "billing", "support", "unlock"]


def _rand(rng, n=8):
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def make_url(label: int, rng: random.Random) -> str:
    """label 1 = phishing-like, 0 = benign-like. Some examples are deliberately 'hard' (overlap)."""
    if label == 0:
        host = rng.choice(BENIGN_NAMES) + rng.choice(["", "-" + rng.choice(BENIGN_NAMES)]) + "." + rng.choice(BENIGN_TLDS)
        if rng.random() < 0.5:
            host = "www." + host
        if rng.random() < 0.08:                     # hard benign: odd-looking but legitimate
            host = rng.choice(["login.", "secure.", "account."]) + host
        scheme = "https" if rng.random() < 0.85 else "http"
        return f"{scheme}://{host}{rng.choice(BENIGN_PATHS)}"
    style = rng.random()
    brand, word = rng.choice(PHISH_BRANDS), rng.choice(PHISH_WORDS)
    if style < 0.25:
        host = f"{word}-{brand}-{rng.choice(PHISH_WORDS)}.{rng.choice(PHISH_TLDS)}"
    elif style < 0.5:
        host = f"{brand}.{word}.{_rand(rng, 6)}-{rng.choice(PHISH_WORDS)}.{rng.choice(PHISH_TLDS)}"
    elif style < 0.65:
        host = ".".join(str(rng.randint(11, 220)) for _ in range(4))
    elif style < 0.8:
        host = brand.replace("l", "1", 1).replace("o", "0", 1) + "-" + word + "." + rng.choice(PHISH_TLDS)
    else:                                          # hard phishing: short and clean looking
        host = _rand(rng, rng.randint(6, 10)) + "." + rng.choice(["com", "net", "xyz"])
    scheme = "http" if rng.random() < 0.7 else "https"
    path = rng.choice(["", "/", f"/{word}/{brand}/index.php", f"/{_rand(rng, 10)}/login.html",
                       f"/wp-content/{word}.php?id={_rand(rng, 12)}", f"/{word}?session={_rand(rng, 20)}"])
    return f"{scheme}://{host}{path}"


# ---------------------------------------------------------------------------------------------
# Behaviour sessions (events + API traces). All invented.
# ---------------------------------------------------------------------------------------------
BENIGN_APIS = ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "RegOpenKeyExW", "RegQueryValueExW",
               "GetProcAddress", "LoadLibraryW", "HeapAlloc", "GetSystemTime", "WaitForSingleObject", "CreateWindowExW"]
MAL_APIS = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CryptEncrypt", "RegSetValueExW",
            "URLDownloadToFileW", "InternetOpenUrlA", "OpenProcess", "AdjustTokenPrivileges", "IsDebuggerPresent"]
GOOD_DOMAINS = ["updates.northwind.example", "cdn.bluepine.example", "api.codeforge.example", "mail.sunrise.example",
                "static.learnhub.example", "www.citylibrary.example", "telemetry.maplewood.example"]
BAD_DOMAINS = ["secure-login-paypa1.example-bad.xyz", "update-account.verify-now.example-bad.top",
               "dl.a8f3k2.example-bad.click", "203.0.113.45", "cdn.office365-verify.example-bad.icu"]


def make_session(label: int, rng: random.Random, session_id: int = 0):
    """Return (events, api_traces) for one simulated execution session.
    label 1 = suspicious behaviour pattern, 0 = normal behaviour. Includes hard examples on both sides.
    """
    t = 1000.0 + session_id * 10000
    pid = 1000
    events, traces = [], []

    def nxt():
        nonlocal pid
        pid += rng.randint(1, 40)
        return pid

    def tick():
        nonlocal t
        t += rng.uniform(0.2, 3.0)
        return round(t, 3)

    root = {"explorer": "C:\\Windows\\explorer.exe", "outlook": "C:\\Program Files\\Office\\outlook.exe",
            "winword": "C:\\Program Files\\Office\\winword.exe", "chrome": "C:\\Program Files\\Chrome\\chrome.exe"}
    parent_key = rng.choice(list(root))
    parent_pid = nxt()
    events.append({"ts": tick(), "type": "process_create", "pid": parent_pid, "ppid": 4, "image": root[parent_key],
                   "parent_image": "C:\\Windows\\System32\\winlogon.exe", "source": "sample"})
    apis_all = {}

    def api_list(n_benign, n_mal):
        calls = [rng.choice(BENIGN_APIS) for _ in range(n_benign)] + [rng.choice(MAL_APIS) for _ in range(n_mal)]
        rng.shuffle(calls)
        return calls

    hard = rng.random() < 0.30   # 30% 'hard' sessions: benign admin activity / weak malicious signals (class overlap)

    if label == 0 and hard:      # benign admin: uses powershell, registry, network
        child = nxt()
        events.append({"ts": tick(), "type": "process_create", "pid": child, "ppid": parent_pid,
                       "image": "C:\\Windows\\System32\\WindowsPowerShell\\powershell.exe", "parent_image": root[parent_key], "source": "sample"})
        odd = rng.random() < 0.35
        events.append({"ts": tick(), "type": "network_connect", "pid": child, "image": "powershell.exe", "dest_ip": "198.51.100.10",
                       "dest_port": rng.choice([443, 8080]) if odd else 443,
                       "domain": rng.choice(BAD_DOMAINS[:2] if odd else GOOD_DOMAINS), "source": "sample"})
        if rng.random() < 0.4:   # legitimate installer adds a start-up entry
            events.append({"ts": tick(), "type": "registry_set", "pid": child, "image": "powershell.exe",
                           "registry_key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\MyTool", "source": "sample"})
        apis_all[child] = ("powershell.exe", api_list(8, rng.randint(0, 1)))
    elif label == 0:
        for _ in range(rng.randint(1, 3)):
            child = nxt()
            events.append({"ts": tick(), "type": "process_create", "pid": child, "ppid": parent_pid,
                           "image": f"C:\\Program Files\\App\\{rng.choice(['helper', 'updater', 'viewer', 'sync'])}.exe",
                           "parent_image": root[parent_key], "source": "sample"})
            d = rng.choice(GOOD_DOMAINS)
            events.append({"ts": tick(), "type": "dns_query", "pid": child, "image": "app.exe", "domain": d, "source": "sample"})
            events.append({"ts": tick(), "type": "network_connect", "pid": child, "image": "app.exe",
                           "dest_ip": f"198.51.100.{rng.randint(1, 250)}", "dest_port": 443, "domain": d, "source": "sample"})
            events.append({"ts": tick(), "type": "file_create", "pid": child, "image": "app.exe",
                           "file": f"C:\\Users\\student\\Documents\\{_rand(rng, 6)}.docx", "source": "sample"})
            apis_all[child] = ("app.exe", api_list(rng.randint(6, 12), 0))
    else:                        # suspicious pattern
        child = nxt()
        shell = rng.choice(["powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"])
        events.append({"ts": tick(), "type": "process_create", "pid": child, "ppid": parent_pid,
                       "image": f"C:\\Windows\\System32\\{shell}", "parent_image": root[parent_key],
                       "cmdline": "(redacted)", "source": "sample"})
        bad = rng.choice(GOOD_DOMAINS) if (hard and rng.random() < 0.6) else rng.choice(BAD_DOMAINS)
        if rng.random() < 0.7:   # sometimes the visit comes from a link in a browser/mail client
            events.append({"ts": tick(), "type": "url_visit", "pid": parent_pid, "image": root[parent_key],
                           "url": f"http://{bad}/{rng.choice(PHISH_WORDS)}/index.html", "source": "sample"})
        events.append({"ts": tick(), "type": "dns_query", "pid": child, "image": shell, "domain": bad, "source": "sample"})
        events.append({"ts": tick(), "type": "network_connect", "pid": child, "image": shell,
                       "dest_ip": "203.0.113.45", "dest_port": rng.choice([443, 8080, 4444]), "domain": bad, "source": "sample"})
        events.append({"ts": tick(), "type": "file_create", "pid": child, "image": shell,
                       "file": "C:\\Users\\student\\AppData\\Local\\Temp\\" + _rand(rng, 7) + ".exe", "source": "sample"})
        if (not hard) and rng.random() < 0.8:
            events.append({"ts": tick(), "type": "registry_set", "pid": child, "image": shell,
                           "registry_key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", "source": "sample"})
        if (not hard) and rng.random() < 0.5:
            for i in range(rng.randint(3, 6)):
                events.append({"ts": tick(), "type": "file_create", "pid": child, "image": shell,
                               "file": f"C:\\Users\\student\\Documents\\report{i}.docx.locked", "source": "sample"})
        apis_all[child] = (shell, api_list(rng.randint(3, 6), rng.randint(0, 1) if hard else rng.randint(2, 5)))

    for p, (name, calls) in apis_all.items():
        t_api = t
        traces.append({"pid": p, "process": name,
                       "calls": [{"ts": round(t_api + i * 0.05, 3), "api": a} for i, a in enumerate(calls)]})
    return events, traces
