// Motion is an enhancement. This script runs in the head so the "motion" class
// is set before first paint; without it (no script, or reduced motion asked
// for) every element is simply visible in its final state.
(() => {
  if (
    matchMedia("(prefers-reduced-motion: reduce)").matches ||
    !("IntersectionObserver" in window)
  )
    return;
  document.documentElement.classList.add("motion");

  const hex = () =>
    Math.floor(Math.random() * 256)
      .toString(16)
      .padStart(2, "0");

  // Replays the moment the page is about: inputs mutate, one of them crashes
  // the target, and the finding is written up.
  function fuzz(card) {
    const bytes = [...card.querySelectorAll(".fuzz-bytes b")];
    const crashing = bytes.map((byte) => byte.textContent);
    const status = card.querySelector(".fuzz-status");
    const counter = card.querySelector("[data-execs]");
    const total = Number(counter.textContent);
    const replay = card.querySelector("[data-replay]");
    const duration = 2600;
    let timer;
    function play() {
      clearInterval(timer);
      card.classList.remove("found");
      card.classList.add("fuzzing");
      status.textContent = status.dataset.running;
      const started = performance.now();
      timer = setInterval(() => {
        const progress = Math.min(1, (performance.now() - started) / duration);
        if (progress < 1) {
          for (const byte of bytes) byte.textContent = hex();
          counter.textContent = Math.round(total * progress * progress);
          return;
        }
        clearInterval(timer);
        bytes.forEach((byte, index) => {
          byte.textContent = crashing[index];
        });
        counter.textContent = total;
        status.textContent = status.dataset.found;
        card.classList.remove("fuzzing");
        card.classList.add("found");
      }, 70);
    }
    replay.hidden = false;
    replay.addEventListener("click", play);
    play();
  }

  // Plays a terminal recording: its lines appear at the times the transcript
  // gives them. The markup already holds every line, so a page without this
  // script shows the finished session.
  function terminal(figure, whenVisible) {
    const lines = [...figure.querySelectorAll(".term-line")];
    const replay = figure.querySelector("[data-term-replay]");
    let timers = [];
    function play() {
      for (const timer of timers) clearTimeout(timer);
      for (const line of lines) line.classList.add("pending");
      timers = lines.map((line, index) =>
        setTimeout(
          () => {
            line.classList.remove("pending");
            if (index === lines.length - 1) replay.hidden = false;
          },
          Number(line.dataset.at) * 1000,
        ),
      );
    }
    replay.addEventListener("click", play);
    whenVisible(figure, play);
  }

  // How far down the page the reader is, for the line along the top of the
  // window: --read runs from 0 to 1.
  function progress() {
    const root = document.documentElement;
    let queued = false;
    const measure = () => {
      queued = false;
      const most = root.scrollHeight - window.innerHeight;
      root.style.setProperty(
        "--read",
        most > 0 ? Math.min(1, window.scrollY / most) : 0,
      );
    };
    const ask = () => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(measure);
    };
    window.addEventListener("scroll", ask, { passive: true });
    window.addEventListener("resize", ask);
    measure();
  }

  document.addEventListener("DOMContentLoaded", () => {
    // Sections arrive as they are scrolled to, and again when they come back.
    // One is reset only once it is clear of the window by a margin, so nothing
    // blinks out at the edge while part of it is still in view.
    const arrive = new IntersectionObserver(
      (entries) => {
        for (const entry of entries)
          if (entry.isIntersecting) entry.target.classList.add("in");
      },
      { rootMargin: "0px 0px -8% 0px", threshold: 0.08 },
    );
    const leave = new IntersectionObserver(
      (entries) => {
        for (const entry of entries)
          if (!entry.isIntersecting) entry.target.classList.remove("in");
      },
      { rootMargin: "12% 0px 12% 0px" },
    );
    for (const element of document.querySelectorAll("[data-reveal]")) {
      arrive.observe(element);
      leave.observe(element);
    }
    progress();
    for (const card of document.querySelectorAll("[data-fuzz]")) fuzz(card);
    const starts = new Map();
    const screens = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (!entry.isIntersecting) continue;
          screens.unobserve(entry.target);
          starts.get(entry.target)();
        }
      },
      { threshold: 0.35 },
    );
    for (const figure of document.querySelectorAll("[data-term]"))
      terminal(figure, (target, play) => {
        starts.set(target, play);
        screens.observe(target);
      });
  });
})();
