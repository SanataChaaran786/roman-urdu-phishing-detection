document.addEventListener("DOMContentLoaded", () => {

    // ==========================
    // Elements
    // ==========================

    const form = document.querySelector("#scanner form");
    const textarea = document.querySelector("#scanner textarea");
    const submitBtn = form ? form.querySelector('button[type="submit"]') : null;
    const submitBtnHTML = submitBtn ? submitBtn.innerHTML : "";
    const resultCard = document.getElementById("resultCard");
    const progressBar = document.querySelector(".progress-bar");
    const historyTable = document.getElementById("historyTable");

    // ==========================
    // Auto Focus (without jumping the page down)
    // ==========================

    if (textarea && !resultCard) {
        textarea.focus({ preventScroll: true });
    }

    // ==========================
    // Loading state
    // ==========================

    if (form && submitBtn) {
        form.addEventListener("submit", () => {
            // disable AFTER the submit has started, so the form is still sent
            setTimeout(() => {
                submitBtn.disabled = true;
                submitBtn.innerHTML = `
                    <span class="spinner-border spinner-border-sm me-2"></span>
                    Analyzing... please wait
                `;
            }, 0);
        });
    }

    // Coming back with the browser Back button: restore the button
    window.addEventListener("pageshow", () => {
        if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.innerHTML = submitBtnHTML;
        }
    });

    // ==========================
    // Scroll to the result after a scan
    // ==========================

    if (resultCard) {
        setTimeout(() => {
            resultCard.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });
        }, 150);
    }

    // ==========================
    // Animate Confidence Bar
    // ==========================

    if (progressBar) {
        const targetWidth = progressBar.style.width;

        progressBar.style.width = "0%";

        setTimeout(() => {
            progressBar.style.transition = "width 1s ease";
            progressBar.style.width = targetWidth;
        }, 200);
    }

    // ==========================
    // Save Scan History (no duplicates on refresh)
    // ==========================

    const prediction = resultCard
        ? resultCard.querySelector(".info-card h3")
        : null;

    if (prediction && textarea && textarea.value.trim() !== "") {

        let history = [];
        try {
            history = JSON.parse(localStorage.getItem("scanHistory")) || [];
        } catch (e) {
            history = [];
        }

        const entry = {
            time: new Date().toLocaleString(),
            prediction: prediction.innerText,
            message: textarea.value.trim().substring(0, 60)
        };

        const last = history[0];
        const isRepeat = last &&
            last.message === entry.message &&
            last.prediction === entry.prediction;

        if (!isRepeat) {
            history.unshift(entry);
            history = history.slice(0, 5);
            localStorage.setItem("scanHistory", JSON.stringify(history));
        }
    }

    // ==========================
    // Display History (safe: text is never inserted as HTML)
    // ==========================

    function emptyRow() {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 3;
        td.className = "text-center";
        td.textContent = "No scans yet.";
        tr.appendChild(td);
        return tr;
    }

    function renderHistory() {
        if (!historyTable) return;

        let history = [];
        try {
            history = JSON.parse(localStorage.getItem("scanHistory")) || [];
        } catch (e) {
            history = [];
        }

        historyTable.textContent = "";

        if (history.length === 0) {
            historyTable.appendChild(emptyRow());
            return;
        }

        history.forEach(scan => {
            const tr = document.createElement("tr");
            ["time", "prediction", "message"].forEach(key => {
                const td = document.createElement("td");
                td.textContent = scan[key];      // textContent = no HTML injection
                td.setAttribute("dir", "auto");  // Urdu reads right to left
                tr.appendChild(td);
            });
            historyTable.appendChild(tr);
        });
    }

    renderHistory();

    // ==========================
    // Clear History Button
    // ==========================

    if (historyTable) {

        const clearBtn = document.createElement("button");
        clearBtn.type = "button";
        clearBtn.className = "btn btn-outline-danger mt-3";
        clearBtn.innerHTML = '<i class="fa-solid fa-trash"></i> Clear History';

        historyTable.parentElement.appendChild(clearBtn);

        clearBtn.addEventListener("click", () => {
            localStorage.removeItem("scanHistory");
            renderHistory();
        });
    }

    // ==========================
    // Toast Notification
    // ==========================

    if (resultCard) {

        const toast = document.createElement("div");

        toast.className =
            "position-fixed top-0 end-0 m-4 alert alert-success shadow";

        toast.style.zIndex = "9999";
        toast.style.pointerEvents = "none";

        toast.innerHTML = `
            <i class="fa-solid fa-circle-check me-2"></i>
            Scan completed.
        `;

        document.body.appendChild(toast);

        setTimeout(() => {
            toast.style.transition = "opacity .4s ease";
            toast.style.opacity = "0";
            setTimeout(() => toast.remove(), 450);
        }, 2000);
    }

    // ==========================
    // Section reveal
    // (not the hero and not the scanner, so they are always usable)
    // ==========================

    const sections = document.querySelectorAll(
        "section:not(#home):not(#scanner)"
    );

    if ("IntersectionObserver" in window) {

        const observer = new IntersectionObserver((entries) => {
            entries.forEach(entry => {
                if (entry.isIntersecting) {
                    entry.target.classList.add("show-section");
                    observer.unobserve(entry.target);
                }
            });
        }, { threshold: 0.05 });

        sections.forEach(item => {
            item.classList.add("hidden-section");
            observer.observe(item);
        });
    }

    // ==========================
    // Navbar links jump straight to the section
    // ==========================

    document.querySelectorAll('a[href^="#"]').forEach(link => {

        link.addEventListener("click", function (e) {

            const target = document.querySelector(
                this.getAttribute("href")
            );

            if (target) {
                e.preventDefault();
                target.scrollIntoView({
                    behavior: "instant",
                    block: "start"
                });
            }
        });
    });

    // ==========================
    // Scroll Up / Down buttons
    // ==========================

    const wrap = document.createElement("div");
    wrap.className = "scroll-btns";
    wrap.innerHTML = `
        <button type="button" id="scrollUp" title="Scroll up" aria-label="Scroll up">&#9650;</button>
        <button type="button" id="scrollDown" title="Scroll down" aria-label="Scroll down">&#9660;</button>
    `;
    document.body.appendChild(wrap);

    function step(direction) {
        window.scrollBy({
            top: direction * Math.round(window.innerHeight * 0.8),
            behavior: "smooth"
        });
    }

    document.getElementById("scrollUp").addEventListener("click", () => step(-1));
    document.getElementById("scrollDown").addEventListener("click", () => step(1));

});
