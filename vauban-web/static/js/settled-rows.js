// A list of decisions (`data-settles`) redraws itself while a person reads
// it. When a row closes, the ones below move up: a click meant for one
// request would land on the button of another. The same goes for the page
// that opens again after a decision. A decision sent within
// SETTLE_MS of its own row appearing or moving is therefore not sent, and
// the page says why. Rows that did not move stay usable, so a flood of new
// requests does not stop anybody from deciding.
(function () {
    'use strict';
    var SETTLE_MS = 1000;
    var LIST = '[data-settles]';
    var before = null;
    var moved = new Map();

    function places() {
        var tops = new Map();
        document.querySelectorAll(LIST + ' form').forEach(function (form) {
            tops.set(form.action, form.getBoundingClientRect().top);
        });
        return tops;
    }

    // Loaded after the list: every row has just appeared.
    places().forEach(function (top, action) {
        moved.set(action, performance.now());
    });

    document.addEventListener('htmx:beforeSwap', function (evt) {
        var target = evt.detail && evt.detail.target;
        if (target && target.matches && target.matches(LIST)) {
            before = { tops: places(), at: performance.now() };
        }
    });

    document.addEventListener('htmx:afterSettle', function () {
        if (!before) {
            return;
        }
        var old = before.tops;
        var now = performance.now();
        var kept = new Map();
        before = null;
        places().forEach(function (top, action) {
            var was = old.get(action);
            if (was === undefined || Math.abs(was - top) > 4) {
                kept.set(action, now);
            } else if (moved.has(action)) {
                kept.set(action, moved.get(action));
            }
        });
        moved = kept;
    });

    document.addEventListener('submit', function (evt) {
        var form = evt.target;
        if (!form.closest || !form.closest(LIST)) {
            return;
        }
        var now = performance.now();
        // Between the redraw and its end, no row has a known place yet.
        var redrawing = before && now - before.at < SETTLE_MS;
        var at = moved.get(form.action);
        if (!redrawing && (at === undefined || now - at >= SETTLE_MS)) {
            return;
        }
        evt.preventDefault();
        evt.stopImmediatePropagation();
        document.body.dispatchEvent(new CustomEvent('showToast', {
            detail: {
                type: 'info',
                message: 'The list just changed. Nothing was sent: check the request, then click again.'
            }
        }));
    }, true);
})();
