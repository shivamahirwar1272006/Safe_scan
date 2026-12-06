
const STORAGE_KEY = "safescan_history_v2";

function getHistory() {
    try {
        return JSON.parse(localStorage.getItem(STORAGE_KEY)) || [];
    } catch {
        return [];
    }
}

function saveScan(type, risk, score) {
    const history = getHistory();

    history.unshift({
        type,
        risk,
        score,
        date: new Date().toLocaleString()
    });

    localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify(history.slice(0, 50))
    );

    updateDashboard();
}

function updateDashboard() {
    const history = getHistory();

    document.getElementById("totalScans").textContent =
        history.length;

    document.getElementById("threatsFound").textContent =
        history.filter(item =>
            item.risk === "HIGH" ||
            item.risk === "MEDIUM"
        ).length;

    const list = document.getElementById("historyList");
    list.replaceChildren();

    if (history.length === 0) {
        const empty = document.createElement("p");
        empty.textContent = "No scans yet.";
        list.appendChild(empty);
        return;
    }

    history.forEach(item => {
        const card = document.createElement("div");
        card.className = "history-item";

        const title = document.createElement("strong");
        title.textContent =
            item.type + " — " + item.risk + " RISK";

        const details = document.createElement("small");
        details.textContent =
            "Risk score: " + item.score +
            "/100 | " + item.date;

        card.append(title, details);
        list.appendChild(card);
    });
}

function showReport(element, heading, score, warnings) {
    element.replaceChildren();

    const title = document.createElement("h3");
    title.textContent = heading;

    const scoreText = document.createElement("p");
    scoreText.textContent = "Risk score: " + score + "/100";

    const warningTitle = document.createElement("p");
    warningTitle.textContent = "Analysis details:";

    element.append(title, scoreText, warningTitle);

    if (warnings.length === 0) {
        const message = document.createElement("p");
        message.textContent =
            "No obvious warning signs were detected.";
        element.appendChild(message);
    }

    warnings.forEach(warning => {
        const line = document.createElement("p");
        line.textContent = "⚠ " + warning;
        element.appendChild(line);
    });

    const note = document.createElement("small");
    note.textContent =
        "This is a heuristic estimate, not a security guarantee.";
    element.appendChild(note);

    element.style.display = "block";
}

function getRisk(score) {
    if (score >= 60) return "HIGH";
    if (score >= 30) return "MEDIUM";
    return "LOW";
}

// MESSAGE SCANNER

function analyzeMessage() {
    const input = document.getElementById("message")
        .value.trim();

    if (!input) {
        alert("Please enter a message.");
        return;
    }

    const patterns = [
        [/\b(otp|password|pin|cvv)\b/i,
         "Requests sensitive credentials or security codes.", 30],

        [/\b(urgent|immediately|act now)\b/i,
         "Uses urgency or pressure tactics.", 15],

        [/\b(winner|won|lottery|prize)\b/i,
         "Contains unexpected prize claims.", 20],

        [/\b(account suspended|verify your account)\b/i,
         "Uses account verification threats.", 25],

        [/\b(click here|claim now|login now)\b/i,
         "Uses suspicious call-to-action language.", 15],

        [/https?:\/\//i,
         "Contains a URL requiring separate inspection.", 10],

        [/\b(bit\.ly|tinyurl\.com|t\.co)\b/i,
         "Contains a shortened URL.", 20]
    ];

    let warnings = [];
    let score = 0;

    patterns.forEach(([pattern, warning, points]) => {
        if (pattern.test(input)) {
            warnings.push(warning);
            score += points;
        }
    });

    score = Math.min(score, 100);

    const risk = getRisk(score);

    const result = document.getElementById("result");

    showReport(
        result,
        risk + " RISK DETECTED",
        score,
        warnings
    );

    saveScan("Message", risk, score);
}

// URL SCANNER

function checkURL() {
    const value = document.getElementById("urlInput")
        .value.trim();

    const output = document.getElementById("urlResult");

    if (!value) {
        alert("Please enter a URL.");
        return;
    }

    if (/\s/.test(value)) {
        alert("Please enter a valid URL without spaces.");
        return;
    }

    let url;

    try {
        url = new URL(
            /^https?:\/\//i.test(value)
                ? value
                : "https://" + value
        );

        if (!["http:", "https:"].includes(url.protocol)) {
            throw new Error("Unsupported protocol");
        }

        if (!url.hostname.includes(".")) {
            throw new Error("Invalid hostname");
        }

    } catch {
        alert("Invalid website URL.");
        return;
    }

    let warnings = [];
    let score = 0;

    if (url.protocol !== "https:") {
        warnings.push("Website does not use HTTPS.");
        score += 20;
    }

    if (url.username || url.password) {
        warnings.push("URL contains embedded credentials.");
        score += 30;
    }

    if (url.hostname.startsWith("xn--") ||
        url.hostname.includes(".xn--")) {
        warnings.push("Domain uses encoded international characters.");
        score += 20;
    }

    if (url.hostname.split(".").length > 4) {
        warnings.push("Unusually complex subdomain structure.");
        score += 15;
    }

    if (/^(bit\.ly|tinyurl\.com|t\.co)$/i.test(url.hostname)) {
        warnings.push("URL uses a shortening service.");
        score += 20;
    }

    score = Math.min(score, 100);

    const risk = getRisk(score);

    showReport(
        output,
        risk + " RISK INDICATOR",
        score,
        warnings
    );

    saveScan("URL", risk, score);
}

// CLEAR HISTORY

function clearHistory() {
    if (confirm("Delete all saved scan history?")) {
        localStorage.removeItem(STORAGE_KEY);
        updateDashboard();
    }
}

// INITIALIZE DASHBOARD

updateDashboard();