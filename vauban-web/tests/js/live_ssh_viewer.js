// Runs the operator's SSH viewer of the shipped vauban-components.js on
// the shipped xterm.js, without a browser. Started by
// tests/web/live_ssh_viewer_runtime_test.rs: node live_ssh_viewer.js
//
// Browsers make every timer turn cost at least 4 ms, and a second in a
// hidden tab. Timers are therefore counted here, not timed: the number of
// turns the viewer needs is what makes it follow the session or not.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const root = path.join(__dirname, '..', '..', 'static', 'js');
const quiet = () => {};

function world() {
    const timers = [];
    let nextTimer = 1;
    const element = () => ({
        style: {}, classList: { add: quiet, remove: quiet }, dataset: {},
        setAttribute: quiet, appendChild: quiet, addEventListener: quiet,
        getContext: () => null
    });
    const box = {
        console, Uint8Array, ArrayBuffer, DataView, TextEncoder, TextDecoder,
        queueMicrotask, performance,
        navigator: { userAgent: 'node', platform: 'node', language: 'en' },
        document: {
            hidden: false, fullscreenEnabled: false, cookie: '',
            addEventListener: quiet, removeEventListener: quiet,
            createElement: element, querySelector: () => null,
            documentElement: element(), body: element()
        },
        addEventListener: quiet, removeEventListener: quiet,
        location: { protocol: 'https:', host: 'bastion.example.com' },
        setTimeout: (fn) => { timers.push({ id: nextTimer, fn }); return nextTimer++; },
        clearTimeout: (id) => {
            const at = timers.findIndex((t) => t.id === id);
            if (at >= 0) timers.splice(at, 1);
        },
        setInterval: () => 0, clearInterval: quiet
    };
    box.window = box.self = box.globalThis = box;
    // The clock of the page: real, plus what a test adds to it.
    box.skew = 0;
    box.Date = class extends Date { static now() { return Date.now() + box.skew; } };
    vm.createContext(box);
    for (const file of ['vendor/xterm.min.js', 'vauban-components.js']) {
        vm.runInContext(fs.readFileSync(path.join(root, file), 'utf8'), box, { filename: file });
    }
    const settle = () => new Promise((resolve) => setImmediate(resolve));
    return {
        box,
        settle,
        // One timer turn of the browser: what is due now, then the
        // promises it settled.
        turn: async () => {
            const due = timers.splice(0);
            for (const timer of due) timer.fn();
            await settle();
            return due.length > 0;
        },
        // Turns until nothing is waiting.
        drain: async function (limit) {
            let turns = 0;
            await settle();
            while (timers.length > 0) {
                assert(turns < limit, `still not drawn after ${limit} timer turns`);
                await this.turn();
                turns++;
            }
            return turns;
        }
    };
}

function viewer(w) {
    const v = w.box.vaubanLiveViewer(w.box.vaubanLiveSshScreen());
    v.$refs = {};
    // setup() needs a page to draw in; the rest of the terminal does not.
    const Real = w.box.Terminal;
    w.box.Terminal = class extends Real { open() {} };
    const listeners = {};
    v.$refs.terminal = { style: {}, addEventListener: (name, fn) => { listeners[name] = fn; } };
    assert.notStrictEqual(v.setup(), false);
    w.box.Terminal = Real;
    // Without a page there is no scroll area: scroll the buffer directly.
    const core = v._terminal()._core;
    core.viewport = { scrollLines: (lines) => core.scrollLines(lines, false, 1), syncScrollArea: quiet, reset: quiet };
    let seq = 0;
    let generation = 0;
    const frame = (kind, payload) => {
        const bytes = new Uint8Array(13 + payload.length);
        const dv = new DataView(bytes.buffer);
        dv.setUint8(0, kind);
        dv.setUint32(1, generation, true);
        dv.setUint32(5, seq, true);
        bytes.set(payload, 13);
        v.onBinary(bytes.buffer);
    };
    return {
        v,
        listeners,
        sync: (cols, rows, screen) => {
            generation++;
            v.onText(JSON.stringify({ type: 'sync', protocol: 'ssh', cols, rows, stream_generation: generation, seq }));
            frame(0x10, new TextEncoder().encode(screen));
        },
        output: (text) => { seq++; frame(0x11, new TextEncoder().encode(text)); },
        resize: (cols, rows) => {
            seq++;
            const p = new Uint8Array(4);
            new DataView(p.buffer).setUint16(0, cols, true);
            new DataView(p.buffer).setUint16(2, rows, true);
            frame(0x12, p);
        }
    };
}

function screenOf(v) {
    const term = v._terminal();
    const buffer = term.buffer.active;
    const rows = [];
    for (let y = 0; y < term.rows; y++) {
        rows.push(buffer.getLine(buffer.baseY + y).translateToString(true));
    }
    return rows.join('\n').trimEnd();
}

const tests = {
    async battle_high_output_is_drawn_without_a_timer_turn_per_frame() {
        const w = world();
        const s = viewer(w);
        s.sync(80, 24, '$ du /\r\n');
        await w.drain(10);
        for (let i = 0; i < 20000; i++) s.output(`${i * 8}\t/usr/share/dir${i}\r\n`);
        // A turn per frame would take 20,000 of them: 80 s at 4 ms.
        const turns = await w.drain(400);
        assert(screenOf(s.v).endsWith('/usr/share/dir19999'), 'the last line is on the screen');
        assert.strictEqual(s.v.ended, false);
        console.log(`   ${turns} timer turns for 20,000 frames`);
    },

    // Any mix of output cut anywhere, resizes and timer turns gives the
    // screen of a terminal that applied the same things one at a time.
    async prop_order_of_output_and_resizes_is_kept() {
        for (let seed = 1; seed <= 60; seed++) {
            let state = seed;
            const random = (n) => {
                state = (Math.imul(state, 1103515245) + 12345) >>> 0;
                return (state >>> 8) % n;
            };
            const w = world();
            const s = viewer(w);
            const model = new w.box.Terminal({ cols: 80, rows: 24, scrollback: 1000, allowProposedApi: true });
            const apply = async (text) => {
                let done = false;
                model.write(text, () => { done = true; });
                while (!done) await w.turn();
            };
            // The model draws first, alone; then the viewer gets it all.
            const script = [];
            for (let i = 0; i < 40; i++) {
                if (random(5) === 0) {
                    script.push({ cols: 20 + random(100), rows: 5 + random(40) });
                } else {
                    const pieces = ['x'.repeat(random(200)), '\r\n', '\x1b[31m', '\x1b[2J', '\x1b[3;7H', '\x1b', '[1A', 'tail'];
                    script.push(Array.from({ length: 1 + random(6) }, () => pieces[random(pieces.length)]).join(''));
                }
            }
            await apply('$ ');
            for (const item of script) {
                if (typeof item === 'string') await apply(item);
                else model.resize(item.cols, item.rows);
            }
            w.box.document.hidden = seed % 3 === 0;
            s.sync(80, 24, '$ ');
            for (const item of script) {
                if (typeof item === 'string') s.output(item);
                else s.resize(item.cols, item.rows);
                if (random(4) === 0) await w.turn();
            }
            await w.drain(500);
            assert.strictEqual(s.v._terminal().cols, model.cols, `seed ${seed}`);
            assert.strictEqual(s.v._terminal().rows, model.rows, `seed ${seed}`);
            assert.strictEqual(screenOf(s.v), screenOf({ _terminal: () => model }), `seed ${seed}`);
        }
    },

    // A hidden tab gets one turn a second: a burst larger than the window
    // must not need one turn per window.
    async gwt_hidden_tab_draws_a_burst_in_few_turns() {
        const w = world();
        const s = viewer(w);
        s.sync(80, 24, '');
        await w.drain(10);
        w.box.document.hidden = true;
        const line = `${'y'.repeat(70)}\r\n`.repeat(100);
        for (let i = 0; i < 1000; i++) s.output(line);
        s.output('end');
        const turns = await w.drain(5);
        assert(screenOf(s.v).endsWith('end'));
        console.log(`   ${turns} timer turns for 7 MB in a hidden tab`);
    },

    async gwt_late_picture_is_not_called_live() {
        const w = world();
        const s = viewer(w);
        s.sync(80, 24, '$ ');
        await w.drain(10);
        assert.strictEqual(s.v.stateLabel(), 'LIVE');
        s.output('old');
        w.box.skew += 5000;
        await w.drain(10);
        assert.strictEqual(s.v.stateLabel(), 'Behind the session');
        assert.notStrictEqual(s.v.detail, '');
        s.output('new');
        await w.drain(10);
        assert.strictEqual(s.v.stateLabel(), 'LIVE');
        assert.strictEqual(s.v.detail, '');
    },

    async gwt_catching_up_does_not_hide_that_the_view_is_paused() {
        const w = world();
        const s = viewer(w);
        s.sync(80, 24, '$ ');
        await w.drain(10);
        s.output('old');
        s.v.onText('{"type":"paused","cause":"owner_disconnected"}');
        const said = s.v.detail;
        w.box.skew += 5000;
        await w.drain(10);
        assert(s.v.stateLabel().startsWith('Paused'));
        assert.strictEqual(s.v.detail, said);
    },

    async limit_backlog_ends_the_view_and_blanks_it() {
        const w = world();
        const s = viewer(w);
        s.sync(80, 24, 'secret prompt');
        await w.drain(10);
        const megabyte = 'secret '.repeat(150000);
        let given = 0;
        while (!s.v.ended && given < 64) { s.output(megabyte); given++; }
        assert(s.v.ended, 'the view gave up');
        assert(given > 24, `gave up after ${given} MB only`);
        assert(s.v.detail.includes('too slow'), s.v.detail);
        await w.drain(50);
        assert.strictEqual(screenOf(s.v), '');
    },

    // What the terminal already held when the view ended is wiped too.
    async attack_ended_view_shows_nothing_that_was_still_waiting() {
        const w = world();
        const s = viewer(w);
        s.sync(80, 24, 'secret');
        for (let i = 0; i < 500; i++) s.output('secret\r\n');
        s.v.finish('The session has ended.');
        await w.drain(50);
        assert.strictEqual(screenOf(s.v), '');
        s.output('late secret');
        await w.drain(50);
        assert.strictEqual(screenOf(s.v), '');
    },

    // A scroll nobody asked for is undone; the operator's own is kept.
    async gwt_view_follows_the_output_unless_the_operator_scrolls() {
        const w = world();
        const s = viewer(w);
        s.sync(80, 24, '');
        const lines = 'line\r\n'.repeat(200);
        s.output(lines);
        await w.drain(10);
        const active = () => s.v._terminal().buffer.active;
        s.v._terminal().scrollToTop();
        assert.strictEqual(active().viewportY, 0, 'the test does scroll');
        s.output(lines);
        await w.drain(10);
        assert.strictEqual(active().viewportY, active().baseY);

        s.listeners.wheel();
        s.v._terminal().scrollToTop();
        s.output(lines);
        await w.drain(10);
        assert.strictEqual(active().viewportY, 0, 'left where the operator looks');

        s.v._terminal().scrollToBottom();
        w.box.skew += 2000;
        s.output(lines);
        await w.drain(10);
        s.v._terminal().scrollToTop();
        s.output(lines);
        await w.drain(10);
        assert.strictEqual(active().viewportY, active().baseY, 'follows again');
    },

    // The owner came back: the new initial state replaces everything.
    async gwt_new_initial_state_drops_the_waiting_output() {
        const w = world();
        const s = viewer(w);
        s.sync(80, 24, 'before');
        for (let i = 0; i < 5000; i++) s.output('stale output of the first stream\r\n');
        s.sync(100, 30, 'after');
        s.output(' more');
        await w.drain(50);
        assert.strictEqual(screenOf(s.v), 'after more');
        assert.strictEqual(s.v._terminal().cols, 100);
    }
};

module.exports = { world, viewer, screenOf, tests };

if (require.main === module) {
    (async () => {
        for (const [name, test] of Object.entries(tests)) {
            try {
                await test();
                console.log(`ok ${name}`);
            } catch (error) {
                console.log(`FAILED ${name}: ${error.stack}`);
                process.exitCode = 1;
            }
        }
    })();
}
