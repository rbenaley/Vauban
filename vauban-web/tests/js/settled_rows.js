// Runs the shipped settled-rows.js on a page of forms, without a browser.
// Started by tests/web/mcp_settled_rows_runtime_test.rs.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const source = fs.readFileSync(
    path.join(__dirname, '..', '..', 'static', 'js', 'settled-rows.js'), 'utf8');

function world(...loaded) {
    const on = {};
    const w = { now: 5000, rows: [], toasts: [] };
    const list = { matches: (s) => s === '[data-settles]' };
    const form = (action, top) => ({
        action, getBoundingClientRect: () => ({ top }),
        closest: (s) => (s === '[data-settles]' ? list : null)
    });
    const box = {
        performance: { now: () => w.now },
        CustomEvent: function (type, init) { this.type = type; this.detail = init.detail; },
        document: {
            addEventListener: (type, fn) => { on[type] = fn; },
            querySelectorAll: () => w.rows,
            body: { dispatchEvent: (e) => w.toasts.push(e.type) }
        }
    };
    w.draw = (...actions) => { w.rows = actions.map((a, i) => form(a, i * 100)); };
    w.draw(...loaded);
    vm.runInNewContext(source, box);
    w.begin = (target) => on['htmx:beforeSwap']({ detail: { target: target || list } });
    w.settle = () => on['htmx:afterSettle']({});
    w.redraw = (...actions) => { w.begin(); w.draw(...actions); w.settle(); };
    // The form under a pointer that stays at `top`, clicked now.
    w.click = (top, el) => {
        let sent = true;
        const target = el || w.rows.find((r) => r.getBoundingClientRect().top === top);
        on.submit({ target, preventDefault: () => { sent = false; }, stopImmediatePropagation() {} });
        return sent ? target.action : null;
    };
    return w;
}

const scenarios = {
    attack_a_click_on_a_row_that_just_moved_approves_nothing() {
        const w = world();
        w.draw('/a', '/b');
        assert.strictEqual(w.click(0), '/a');
        w.redraw('/b');
        assert.strictEqual(w.click(0), null);
        assert.deepStrictEqual(w.toasts, ['showToast']);
        w.now += 999;
        assert.strictEqual(w.click(0), null);
        w.now += 1;
        assert.strictEqual(w.click(0), '/b');
    },
    attack_a_later_redraw_does_not_shorten_the_wait() {
        const w = world();
        w.draw('/a', '/b');
        w.redraw('/b');
        w.now += 500;
        w.redraw('/b', '/c');
        assert.strictEqual(w.click(0), null);
        w.now += 500;
        assert.strictEqual(w.click(0), '/b');
        assert.strictEqual(w.click(100), null);
    },
    attack_a_flood_of_new_rows_stops_no_decision() {
        const w = world();
        w.draw('/a');
        for (let n = 0; n < 50; n++) {
            w.now += 100;
            w.redraw('/a', '/n' + n);
            assert.strictEqual(w.click(0), '/a');
        }
    },
    attack_a_click_during_the_redraw_approves_nothing() {
        const w = world();
        w.draw('/a', '/b');
        w.begin();
        w.draw('/b');
        assert.strictEqual(w.click(0), null);
        // A redraw given up does not lock the page.
        w.now += 1000;
        assert.strictEqual(w.click(0), '/b');
    },
    attack_a_click_on_a_page_that_just_opened_approves_nothing() {
        const w = world('/a', '/b');
        assert.strictEqual(w.click(0), null);
        w.now += 1000;
        assert.strictEqual(w.click(0), '/a');
    },
    other_forms_and_redraws_are_left_alone() {
        const w = world();
        w.draw('/a');
        w.begin({ matches: () => false });
        w.draw('/a', '/b');
        w.settle();
        assert.strictEqual(w.click(100), '/b');
        assert.strictEqual(w.click(0, { action: '/x', closest: () => null }), '/x');
    }
};

for (const [name, run] of Object.entries(scenarios)) {
    run();
    console.log('ok ' + name);
}
