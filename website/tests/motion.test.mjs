import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

async function run({ reduced }) {
  const classes = new Set();
  const listeners = {};
  const document = {
    documentElement: { classList: { add: (name) => classes.add(name) } },
    addEventListener(name, fn) {
      listeners[name] = fn;
    },
  };
  const context = {
    document,
    matchMedia: () => ({ matches: reduced }),
    IntersectionObserver: class {},
  };
  context.window = context;
  vm.runInNewContext(
    await readFile(new URL("../src/motion.js", import.meta.url), "utf8"),
    context,
  );
  return { classes, listeners };
}

test("motion is opt-in: nothing is hidden or scheduled when reduced motion is requested", async () => {
  const page = await run({ reduced: true });
  assert.equal(page.classes.size, 0);
  assert.equal(page.listeners.DOMContentLoaded, undefined);
});

test("motion marks the document before first paint when it is allowed", async () => {
  const page = await run({ reduced: false });
  assert.ok(page.classes.has("motion"));
  assert.equal(typeof page.listeners.DOMContentLoaded, "function");
});

// A page with one terminal recording of three lines, and timers the test fires.
async function recording() {
  const classes = new Set();
  const listeners = {};
  const timers = [];
  const line = (at) => {
    const names = new Set();
    return {
      dataset: { at: String(at) },
      names,
      classList: {
        add: (name) => names.add(name),
        remove: (name) => names.delete(name),
      },
    };
  };
  const lines = [line(0), line(1.5), line(3)];
  const replay = {
    hidden: true,
    addEventListener(name, fn) {
      this.click = fn;
    },
  };
  const figure = {
    querySelectorAll: () => lines,
    querySelector: () => replay,
  };
  let observed;
  const context = {
    document: {
      documentElement: {
        classList: { add: (name) => classes.add(name) },
        style: { setProperty() {} },
      },
      addEventListener(name, fn) {
        listeners[name] = fn;
      },
      querySelectorAll: (selector) =>
        selector === "[data-term]" ? [figure] : [],
    },
    addEventListener() {},
    matchMedia: () => ({ matches: false }),
    IntersectionObserver: class {
      constructor(callback) {
        observed = callback;
      }
      observe() {}
      unobserve() {}
    },
    setTimeout: (fn, delay) => timers.push({ fn, delay }),
    clearTimeout: () => {},
  };
  context.window = context;
  vm.runInNewContext(
    await readFile(new URL("../src/motion.js", import.meta.url), "utf8"),
    context,
  );
  listeners.DOMContentLoaded();
  return { lines, replay, timers, figure, show: () => observed };
}

test("a terminal recording plays its lines in order once it scrolls into view", async () => {
  const page = await recording();
  // Nothing is hidden before the recording is on screen.
  assert.ok(page.lines.every((line) => !line.names.has("pending")));
  page.show()([{ isIntersecting: true, target: page.figure }]);
  assert.ok(page.lines.every((line) => line.names.has("pending")));
  assert.deepEqual(
    page.timers.map((timer) => timer.delay),
    [0, 1500, 3000],
  );
  page.timers[0].fn();
  assert.equal(page.lines[0].names.has("pending"), false);
  assert.equal(page.lines[2].names.has("pending"), true);
  for (const timer of page.timers) timer.fn();
  assert.ok(page.lines.every((line) => !line.names.has("pending")));
  assert.equal(page.replay.hidden, false);
});

// A page with one revealed section, and the two observers that watch it.
async function revealing() {
  const names = new Set();
  const section = {
    classList: {
      add: (name) => names.add(name),
      remove: (name) => names.delete(name),
    },
  };
  const listeners = {};
  const observers = [];
  const properties = {};
  const context = {
    document: {
      documentElement: {
        classList: { add() {} },
        style: { setProperty: (name, value) => (properties[name] = value) },
        scrollHeight: 3000,
      },
      addEventListener(name, fn) {
        listeners[name] = fn;
      },
      querySelectorAll: (selector) =>
        selector === "[data-reveal]" ? [section] : [],
    },
    matchMedia: () => ({ matches: false }),
    IntersectionObserver: class {
      constructor(callback, options) {
        this.callback = callback;
        this.options = options;
        this.targets = [];
        observers.push(this);
      }
      observe(target) {
        this.targets.push(target);
      }
      unobserve() {
        throw new Error("a revealed section must stay observed, to replay");
      }
    },
    innerHeight: 1000,
    scrollY: 0,
    events: {},
    addEventListener(name, fn) {
      this.events[name] = fn;
    },
    requestAnimationFrame: (fn) => fn(),
  };
  context.window = context;
  vm.runInNewContext(
    await readFile(new URL("../src/motion.js", import.meta.url), "utf8"),
    context,
  );
  listeners.DOMContentLoaded();
  const watching = observers.filter((o) => o.targets.includes(section));
  return { names, section, watching, properties, context };
}

test("a section arrives when it is scrolled to, and again after it has left", async () => {
  const page = await revealing();
  assert.equal(page.watching.length, 2, "one observer shows it, one resets it");
  const [arrive, leave] = page.watching;
  assert.equal(page.names.has("in"), false);
  arrive.callback([{ isIntersecting: true, target: page.section }]);
  assert.equal(page.names.has("in"), true);
  // Still partly on screen: the wider reset margin has not let go of it.
  arrive.callback([{ isIntersecting: false, target: page.section }]);
  assert.equal(
    page.names.has("in"),
    true,
    "leaving the show zone resets nothing",
  );
  leave.callback([{ isIntersecting: false, target: page.section }]);
  assert.equal(page.names.has("in"), false);
  arrive.callback([{ isIntersecting: true, target: page.section }]);
  assert.equal(page.names.has("in"), true, "it arrives again");
  assert.match(leave.options.rootMargin, /^1[0-9]% 0px 1[0-9]% 0px$/);
});

test("the reading line follows the scroll position, from 0 to 1", async () => {
  const page = await revealing();
  assert.equal(page.properties["--read"], 0);
  page.context.scrollY = 1000;
  page.context.events.scroll();
  assert.equal(page.properties["--read"], 0.5);
  page.context.scrollY = 5000;
  page.context.events.scroll();
  assert.equal(page.properties["--read"], 1, "never past the end");
});
