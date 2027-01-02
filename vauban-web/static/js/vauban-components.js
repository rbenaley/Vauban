// VAUBAN Alpine.js components and HTMX event handlers
//
// This file is loaded as an external script to avoid 'unsafe-inline' in CSP.
// Alpine.js components are registered via Alpine.data() before Alpine initializes.

// AVC444 renderer (RDP viewer, `[rdp] video_encoding = "avc444"`).
//
// An AVC444 session carries two ordinary H.264 4:2:0 streams. The main
// stream is the picture with subsampled chroma. Each auxiliary picture
// carries, for the main picture that has the same timestamp, three of the
// four full-resolution chroma samples of every 2x2 block:
//
//   - Y plane, rows 0..h/2  : U of the odd rows; rows h/2..h: V of the odd rows
//   - U plane (w/2 x h/2)   : U of the odd columns of the even rows
//   - V plane (w/2 x h/2)   : V of the odd columns of the even rows
//
// The fourth sample (even column, even row) is derived from the main
// chroma, which is the average of the block.
//
// The planes are read with VideoFrame.copyTo(): importing a VideoFrame as
// a texture would convert it to RGB first and clip the auxiliary picture,
// whose "colors" are not colors.
//
// Returns null when the browser cannot do it (no WebGL2, no copyTo).
function vaubanAvc444Renderer() {
    if (typeof VideoFrame === 'undefined' || !VideoFrame.prototype.copyTo) {
        return null;
    }
    var canvas = (typeof OffscreenCanvas !== 'undefined')
        ? new OffscreenCanvas(2, 2)
        : document.createElement('canvas');
    var gl = canvas.getContext('webgl2', {
        alpha: false, antialias: false, depth: false, stencil: false
    });
    if (!gl) {
        return null;
    }

    var VS = '#version 300 es\n' +
        'const vec2 P[3] = vec2[3](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));\n' +
        'void main() { gl_Position = vec4(P[gl_VertexID], 0.0, 1.0); }\n';
    var FS = '#version 300 es\n' +
        'precision highp float;\n' +
        'precision highp int;\n' +
        'uniform sampler2D mY, mC0, mC1, aY, aC0, aC1;\n' +
        'uniform int mNv12, aNv12;\n' +
        'uniform ivec2 size;\n' +
        'uniform float thr;\n' +
        'out vec4 o;\n' +
        'vec2 mainC(ivec2 hp) {\n' +
        '  return mNv12 == 1 ? texelFetch(mC0, hp, 0).rg\n' +
        '    : vec2(texelFetch(mC0, hp, 0).r, texelFetch(mC1, hp, 0).r);\n' +
        '}\n' +
        'vec2 auxC(ivec2 hp) {\n' +
        '  return aNv12 == 1 ? texelFetch(aC0, hp, 0).rg\n' +
        '    : vec2(texelFetch(aC0, hp, 0).r, texelFetch(aC1, hp, 0).r);\n' +
        '}\n' +
        // U and V of an odd row, from the auxiliary luma plane.
        'vec2 auxRow(int x, int j, int hh) {\n' +
        '  return vec2(texelFetch(aY, ivec2(x, j), 0).r, texelFetch(aY, ivec2(x, hh + j), 0).r);\n' +
        '}\n' +
        'void main() {\n' +
        '  ivec2 p = ivec2(int(gl_FragCoord.x), size.y - 1 - int(gl_FragCoord.y));\n' +
        '  ivec2 hp = p >> 1;\n' +
        '  int hh = size.y >> 1;\n' +
        '  float y = texelFetch(mY, p, 0).r;\n' +
        '  vec2 avg = mainC(hp);\n' +
        '  vec2 uv;\n' +
        '  if ((p.y & 1) == 1) {\n' +
        '    uv = auxRow(p.x, hp.y, hh);\n' +
        '  } else if ((p.x & 1) == 1) {\n' +
        '    uv = auxC(hp);\n' +
        '  } else {\n' +
        // Fourth sample of the block: 4 * average - the three others. Kept
        // only where it departs clearly from the average, so compression
        // noise is not amplified in flat areas.
        '    vec2 calc = clamp(4.0 * avg - auxC(hp) - auxRow(p.x, hp.y, hh)\n' +
        '      - auxRow(p.x + 1, hp.y, hh), 0.0, 1.0);\n' +
        '    uv = mix(avg, calc, step(thr, abs(calc - avg)));\n' +
        '  }\n' +
        // BT.601 limited range, the matrix the encoder side uses.
        '  float c = 1.164383 * (y - 0.062745);\n' +
        '  float d = uv.x - 0.501961;\n' +
        '  float e = uv.y - 0.501961;\n' +
        '  o = vec4(clamp(vec3(c + 1.596027 * e, c - 0.391762 * d - 0.812968 * e,\n' +
        '    c + 2.017232 * d), 0.0, 1.0), 1.0);\n' +
        '}\n';

    function compile(type, src) {
        var s = gl.createShader(type);
        gl.shaderSource(s, src);
        gl.compileShader(s);
        if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) {
            console.warn('[RDP] AVC444 shader:', gl.getShaderInfoLog(s));
            return null;
        }
        return s;
    }
    var vs = compile(gl.VERTEX_SHADER, VS);
    var fs = compile(gl.FRAGMENT_SHADER, FS);
    if (!vs || !fs) {
        return null;
    }
    var prog = gl.createProgram();
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
        console.warn('[RDP] AVC444 program:', gl.getProgramInfoLog(prog));
        return null;
    }
    gl.useProgram(prog);
    gl.bindVertexArray(gl.createVertexArray());

    var names = ['mY', 'mC0', 'mC1', 'aY', 'aC0', 'aC1'];
    var textures = [];
    for (var i = 0; i < names.length; i++) {
        var t = gl.createTexture();
        gl.activeTexture(gl.TEXTURE0 + i);
        gl.bindTexture(gl.TEXTURE_2D, t);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
        gl.uniform1i(gl.getUniformLocation(prog, names[i]), i);
        textures.push(t);
    }
    var uMNv12 = gl.getUniformLocation(prog, 'mNv12');
    var uANv12 = gl.getUniformLocation(prog, 'aNv12');
    var uSize = gl.getUniformLocation(prog, 'size');
    // 30 / 255, the threshold [MS-RDPEGFX] uses for the same derivation.
    gl.uniform1f(gl.getUniformLocation(prog, 'thr'), 30.0 / 255.0);
    gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);

    var buffers = [null, null];

    // Copy the planes of one decoded frame out of the decoder.
    function copy(frame, slot) {
        var fmt = frame.format;
        if (fmt !== 'I420' && fmt !== 'NV12') {
            return Promise.reject(new Error('unsupported pixel format ' + fmt));
        }
        var size = frame.allocationSize();
        if (!buffers[slot] || buffers[slot].length !== size) {
            buffers[slot] = new Uint8Array(size);
        }
        var buf = buffers[slot];
        var rect = frame.visibleRect;
        return frame.copyTo(buf).then(function (layout) {
            return { buf: buf, layout: layout, nv12: fmt === 'NV12',
                w: rect.width, h: rect.height };
        });
    }

    function plane(unit, src, index, w, h, two) {
        var l = src.layout[index];
        gl.activeTexture(gl.TEXTURE0 + unit);
        gl.pixelStorei(gl.UNPACK_ROW_LENGTH, two ? l.stride / 2 : l.stride);
        gl.texImage2D(gl.TEXTURE_2D, 0, two ? gl.RG8 : gl.R8, w, h, 0,
            two ? gl.RG : gl.RED, gl.UNSIGNED_BYTE, src.buf, l.offset);
    }

    function upload(base, src) {
        var hw = src.w >> 1;
        var hh = src.h >> 1;
        plane(base, src, 0, src.w, src.h, false);
        if (src.nv12) {
            plane(base + 1, src, 1, hw, hh, true);
        } else {
            plane(base + 1, src, 1, hw, hh, false);
            plane(base + 2, src, 2, hw, hh, false);
        }
    }

    return {
        canvas: canvas,
        // Recombine one main frame and its auxiliary frame. Resolves with
        // the canvas that holds the full-chroma picture. The caller keeps
        // ownership of both frames.
        render: function (main, aux) {
            return Promise.all([copy(main, 0), copy(aux, 1)]).then(function (r) {
                var m = r[0];
                var a = r[1];
                if (m.w !== a.w || m.h !== a.h || (m.w & 1) || (m.h & 1)) {
                    throw new Error('main/auxiliary size mismatch');
                }
                if (canvas.width !== m.w || canvas.height !== m.h) {
                    canvas.width = m.w;
                    canvas.height = m.h;
                }
                gl.viewport(0, 0, m.w, m.h);
                upload(0, m);
                upload(3, a);
                gl.uniform1i(uMNv12, m.nv12 ? 1 : 0);
                gl.uniform1i(uANv12, a.nv12 ? 1 : 0);
                gl.uniform2i(uSize, m.w, m.h);
                gl.drawArrays(gl.TRIANGLES, 0, 3);
                return canvas;
            });
        }
    };
}

// Auth keepalive heartbeat (SSH/RDP sessions).
//
// During a live SSH/RDP session every user interaction flows over the
// WebSocket, so the browser issues no HTTP requests and the 15-minute
// access-token cookie is never renewed: `auth_middleware` only rotates
// the cookie and bumps `auth_sessions.last_activity` on HTTP requests.
// Without this, an actively-typing user is logged out (cookie expiry +
// idle-session reaper) the moment they return to the web UI.
//
// This helper pings the existing no-op web route `/htmx/empty` at most
// once per `intervalMs`, and ONLY when real keyboard/mouse activity was
// recorded since the last tick (via `mark()`). The ping is a normal
// same-origin GET that traverses `auth_middleware`, which renews the
// cookie and refreshes `last_activity`. It lives in the web zone (not
// `/api/v1`) so it is independent of the API kill-switch.
function vaubanAuthHeartbeat(intervalMs) {
    var dirty = false;
    var timer = null;
    return {
        mark: function () { dirty = true; },
        start: function () {
            if (timer) return;
            timer = setInterval(function () {
                if (!dirty) return;
                dirty = false;
                fetch('/htmx/empty', {
                    method: 'GET',
                    credentials: 'same-origin',
                    cache: 'no-store',
                    keepalive: true
                }).catch(function () { /* best-effort keepalive */ });
            }, intervalMs);
        },
        stop: function () {
            if (timer) { clearInterval(timer); timer = null; }
        }
    };
}

// ---------------------------------------------------------------------------
// Live observation
// ---------------------------------------------------------------------------
//
// Two sides share this section:
//
//   - the session owner's pages (sshTerminal, rdpViewer) show how many
//     operators are watching and acknowledge each notice;
//   - the operator's page (liveSshViewer, liveRdpViewer) shows the session
//     and sends nothing towards it.

// Owner side. The server sends, on the socket of the terminal or of the
// desktop, {"type":"observation_notice","generation":N,"observer_count":K}.
// The page shows the count and answers with the generation it displayed.
// No answer, no observation: the server never streams to an operator the
// owner's page did not announce.
function vaubanObservationNotice() {
    return {
        observerCount: 0,

        observationText: function () {
            if (this.observerCount <= 0) return '';
            if (this.observerCount === 1) return 'An operator is watching this session';
            return this.observerCount + ' operators are watching this session';
        },

        // True when `msg` was a notice (and was handled).
        handleObservationNotice: function (msg) {
            if (!msg || msg.type !== 'observation_notice') return false;
            var generation = msg.generation;
            var count = msg.observer_count;
            if (!Number.isSafeInteger(generation) || generation < 0) return true;
            if (!Number.isSafeInteger(count) || count < 0) return true;
            var self = this;
            var ws = this.ws;
            this.observerCount = count;
            // Acknowledge once the banner is rendered, on the socket that
            // carried the notice. Not user activity: the keepalive
            // heartbeat is not marked.
            this.$nextTick(function () {
                if (self.ws === ws && ws && ws.readyState === WebSocket.OPEN) {
                    ws.send(JSON.stringify({ type: 'observation_ack', generation: generation }));
                }
            });
            return true;
        },

        // The socket is gone: operators are suspended until this page is
        // back and has acknowledged a new notice.
        clearObservationNotice: function () {
            this.observerCount = 0;
        }
    };
}

// Operator side: frame kinds of the live observation socket. Every binary
// frame starts with kind(1) + stream_generation(u32 LE) + seq(u64 LE).
var VAUBAN_LIVE = {
    SUBPROTOCOL: 'vauban-live.v1',
    TICKET_PREFIX: 'vauban-live.ticket.',
    HEADER_LEN: 13,
    RDP_VIDEO: 0x01,
    RDP_AUX: 0x02,
    RDP_REGION: 0x03,
    RDP_TILE: 0x04,
    SSH_SNAPSHOT: 0x10,
    SSH_OUTPUT: 0x11,
    SSH_RESIZE: 0x12
};

// Seconds as HH:MM:SS, like LiveView::elapsed_label on the server.
function vaubanElapsed(seconds) {
    var s = Math.max(0, Math.floor(seconds));
    var pad = function (n) { return String(n).padStart(2, '0'); };
    return pad(Math.floor(s / 3600)) + ':' + pad(Math.floor((s % 3600) / 60)) + ':' + pad(s % 60);
}

// Behaviour common to both viewers. `screen` supplies:
//   setup()            prepare the display; return false to give up
//   onSync(msg)        a new initial state follows
//   onFrame(kind, buf) one frame; return false while nothing is visible yet
//   blank()            remove what is displayed
//   fit()              adapt the display to the fullscreen state
//   teardown()         release decoders and listeners
//
// The viewer is passive by construction: the only things it ever sends are
// the handshake and {"type":"stop"}.
function vaubanLiveViewer(screen) {
    var viewer = {
        state: 'connecting',
        detail: 'Waiting for the session owner\'s page to show the notice...',
        ended: false,
        // The session itself is over, not only this view of it.
        sessionOver: false,
        // What is displayed is no longer what the session shows now.
        behind: false,
        duration: '',
        fullscreen: false,
        canFullscreen: !!document.fullscreenEnabled,
        sessionId: '',
        ws: null,
        _ticket: '',
        _clock: null,
        _onFullscreen: null,
        _refit: null,
        _generation: null,
        _lastSeq: null,
        _hb: null,
        _activity: null,
        _stopTimer: null,

        init: function () {
            var self = this;
            this.sessionId = this.$el.dataset.session || '';
            this._ticket = this.$el.dataset.ticket || '';
            // The ticket works once: it does not stay in the page.
            this.$el.removeAttribute('data-ticket');
            // Watching is not activity, but an operator moving the pointer
            // or typing in this page is: their login session stays alive.
            this._hb = vaubanAuthHeartbeat(60000);
            this._hb.start();
            this._activity = function () { self._hb.mark(); };
            window.addEventListener('pointermove', this._activity);
            window.addEventListener('keydown', this._activity);
            this._startClock(Number(this.$el.dataset.elapsed) || 0);
            this._onFullscreen = function () {
                self.fullscreen = !!document.fullscreenElement
                    && document.fullscreenElement === self.$refs.screen;
                self.$nextTick(function () { self.fit(); });
            };
            this._refit = function () { self.fit(); };
            document.addEventListener('fullscreenchange', this._onFullscreen);
            window.addEventListener('resize', this._refit);
            this.$nextTick(function () {
                if (self.setup() === false) return;
                self.connect();
            });
        },

        destroy: function () {
            if (this._hb) this._hb.stop();
            if (this._stopTimer) clearTimeout(this._stopTimer);
            if (this._activity) {
                window.removeEventListener('pointermove', this._activity);
                window.removeEventListener('keydown', this._activity);
            }
            this._stopClock();
            if (this._onFullscreen) document.removeEventListener('fullscreenchange', this._onFullscreen);
            if (this._refit) window.removeEventListener('resize', this._refit);
            if (this.ws) this.ws.close(1000, 'Component destroyed');
            this.teardown();
        },

        // Age of the session: what the server said when it rendered the
        // page, plus the time spent here.
        _startClock: function (elapsed) {
            var self = this;
            var origin = Date.now();
            var tick = function () {
                self.duration = vaubanElapsed(elapsed + (Date.now() - origin) / 1000);
            };
            tick();
            this._clock = setInterval(tick, 1000);
        },

        _stopClock: function () {
            if (this._clock) { clearInterval(this._clock); this._clock = null; }
        },

        toggleFullscreen: function () {
            if (this.fullscreen) {
                this._leaveFullscreen();
            } else if (!this.ended && this.$refs.screen) {
                this.$refs.screen.requestFullscreen().catch(function () { /* refused by the browser */ });
            }
        },

        _leaveFullscreen: function () {
            if (this.fullscreen && document.fullscreenElement) {
                document.exitFullscreen().catch(function () { /* already left */ });
            }
        },

        // The request to disconnect the session was refused or lost. The
        // view itself goes on.
        disconnectFailed: function () {
            if (!this.ended) this.detail = 'The session could not be disconnected.';
        },

        stateLabel: function () {
            switch (this.state) {
                case 'live': return this.behind ? 'Behind the session' : 'LIVE';
                case 'syncing': return 'Synchronizing';
                case 'paused': return 'Paused - owner disconnected';
                case 'ended': return 'Ended';
                default: return 'Connecting';
            }
        },

        stateClass: function () {
            switch (this.state) {
                case 'live': return this.behind
                    ? 'bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-300'
                    : 'bg-green-700 text-white';
                case 'paused': return 'bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-300';
                case 'ended': return 'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300';
                default: return 'bg-blue-100 text-blue-800 dark:bg-blue-900/50 dark:text-blue-300';
            }
        },

        connect: function () {
            var self = this;
            var ticket = this._ticket;
            this._ticket = '';
            if (!ticket) {
                this.finish('This live view request has expired. Start it again.');
                return;
            }
            var protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            var url = protocol + '//' + window.location.host + '/ws/sessions/' + this.sessionId + '/live';
            var opened = false;
            // The ticket travels as a subprotocol, never in the URL.
            var ws = new WebSocket(url, [VAUBAN_LIVE.SUBPROTOCOL, VAUBAN_LIVE.TICKET_PREFIX + ticket]);
            ws.binaryType = 'arraybuffer';
            this.ws = ws;

            ws.onopen = function () { opened = true; };
            ws.onmessage = function (event) {
                if (typeof event.data === 'string') {
                    self.onText(event.data);
                } else {
                    self.onBinary(event.data);
                }
            };
            ws.onclose = function (event) {
                // 4401 = the operator's login session expired.
                if (event && event.code === 4401) {
                    window.location.href = '/login?reason=session_expired';
                    return;
                }
                if (self.ended) return;
                self.finish(opened
                    ? 'The connection to the live view was lost.'
                    : 'The live view could not be opened. Start it again.');
            };
            // Never reconnects: a new view needs a new reason and ticket.
        },

        onText: function (text) {
            var msg;
            try { msg = JSON.parse(text); } catch (e) { return; }
            if (!msg) return;
            if (msg.type === 'sync') {
                if (!Number.isSafeInteger(msg.stream_generation)) {
                    this.fail('The live stream is malformed.');
                    return;
                }
                this._generation = msg.stream_generation;
                this._lastSeq = null;
                this.behind = false;
                this.state = 'syncing';
                this.detail = 'Receiving the current screen...';
                this.onSync(msg);
            } else if (msg.type === 'paused') {
                this.state = 'paused';
                this.detail = 'The session owner is disconnected. The view resumes when they are back.';
            } else if (msg.type === 'ended') {
                this.sessionOver = msg.cause === 'session_ended';
                this.finish(typeof msg.message === 'string' ? msg.message : '');
            }
        },

        onBinary: function (data) {
            if (this.ended || this._generation === null) return;
            if (data.byteLength < VAUBAN_LIVE.HEADER_LEN) {
                this.fail('The live stream is malformed.');
                return;
            }
            var dv = new DataView(data);
            var kind = dv.getUint8(0);
            var generation = dv.getUint32(1, true);
            var seq = dv.getUint32(5, true) + dv.getUint32(9, true) * 4294967296;
            if (generation !== this._generation) {
                this.fail('The live stream is out of step with its initial state.');
                return;
            }
            // After the first frame that follows an initial state, the
            // sequence has no hole. The terminal snapshot carries the
            // current number without taking one.
            if (kind !== VAUBAN_LIVE.SSH_SNAPSHOT
                && this._lastSeq !== null && seq !== this._lastSeq + 1) {
                this.fail('The live stream lost a frame.');
                return;
            }
            this._lastSeq = seq;
            var visible = this.onFrame(kind, data.slice(VAUBAN_LIVE.HEADER_LEN));
            if (visible !== false) this.markLive();
        },

        markLive: function () {
            if (this.ended || this.state === 'live') return;
            this.state = 'live';
            this.detail = '';
        },

        // The operator stops watching.
        stop: function () {
            var self = this;
            if (this.ended) return;
            if (this.ws && this.ws.readyState === WebSocket.OPEN) {
                this.ws.send(JSON.stringify({ type: 'stop' }));
                // The server answers with the end of the view. If it does
                // not, end it here.
                this._stopTimer = setTimeout(function () {
                    self.finish('You stopped the live view.');
                }, 2000);
            } else {
                this.finish('You stopped the live view.');
            }
        },

        // Something is wrong with the stream: stop showing it.
        fail: function (message) {
            this.finish(message);
        },

        finish: function (message) {
            if (this.ended) return;
            this.ended = true;
            this.behind = false;
            this.state = 'ended';
            this.detail = message || 'The live view has ended.';
            if (this._stopTimer) { clearTimeout(this._stopTimer); this._stopTimer = null; }
            if (this.ws && this.ws.readyState <= WebSocket.OPEN) {
                try { this.ws.close(1000, 'Viewer closed'); } catch (e) { /* ignore */ }
            }
            this._stopClock();
            // The reason is written outside the fullscreen element.
            this._leaveFullscreen();
            // An ended view shows nothing of the session any more.
            this.blank();
            this.teardown();
        }
    };
    for (var key in screen) {
        if (Object.prototype.hasOwnProperty.call(screen, key)) viewer[key] = screen[key];
    }
    return viewer;
}

// Output given to the terminal and not drawn yet. The rest waits in the
// writer, where an end of the view or a new initial state can drop it.
var VAUBAN_LIVE_WINDOW_BYTES = 64 * 1024;
// Output waiting to be drawn before the view gives up.
var VAUBAN_LIVE_BACKLOG_BYTES = 32 * 1024 * 1024;
// Age of the output being drawn from which the view is no longer live,
// and age under which it is live again.
var VAUBAN_LIVE_BEHIND_MS = 3000;
var VAUBAN_LIVE_CAUGHT_UP_MS = 1500;

// Applies output and steps (reset, resize) to a terminal strictly in the
// order they were given.
//
// xterm.js starts a write on a timer, and a browser makes every timer turn
// last at least 4 ms, or a second in a hidden tab. Waiting for a write
// before giving the next one therefore caps the view at some 200 frames a
// second whatever their size. The terminal is kept supplied instead: a
// write is given from the callback of a previous one, inside the same turn.
//
//   onAge(ms)     age of the output just drawn
//   onOverflow()  more output is waiting than the view may hold
function vaubanTerminalWriter(term, onAge, onOverflow) {
    var queue = [];
    var head = 0;
    var waiting = 0;
    var inFlight = 0;

    function take() {
        var item = queue[head];
        queue[head++] = undefined;
        if (head === queue.length) {
            queue = [];
            head = 0;
        } else if (head >= 1024 && head * 2 >= queue.length) {
            queue = queue.slice(head);
            head = 0;
        }
        return item;
    }

    // A hidden tab gets one timer turn a second: everything up to the next
    // step goes in one write, which the terminal parses in one turn.
    function takeOutput() {
        var first = take();
        if (!document.hidden) return first;
        var items = [first];
        var size = first.bytes.length;
        while (head < queue.length && queue[head].bytes) {
            var next = take();
            items.push(next);
            size += next.bytes.length;
        }
        if (items.length === 1) return first;
        var bytes = new Uint8Array(size);
        var at = 0;
        items.forEach(function (item) {
            bytes.set(item.bytes, at);
            at += item.bytes.length;
        });
        return { bytes: bytes, at: first.at };
    }

    function give(item) {
        var size = item.bytes.length;
        waiting -= size;
        inFlight += size;
        term.write(item.bytes, function () {
            inFlight -= size;
            onAge(Date.now() - item.at);
            if (head < queue.length && !queue[head].bytes) {
                // Not from inside a write of the terminal.
                Promise.resolve().then(pump);
            } else {
                pump();
            }
        });
    }

    function pump() {
        while (head < queue.length) {
            if (queue[head].bytes) {
                if (inFlight >= VAUBAN_LIVE_WINDOW_BYTES) return;
                give(takeOutput());
            } else {
                // What came before is drawn first.
                if (inFlight > 0) return;
                try { take().step(term); } catch (e) { /* the next ones still apply */ }
            }
        }
    }

    function drop() {
        queue = [];
        head = 0;
        waiting = 0;
    }

    return {
        write: function (bytes) {
            if (bytes.length === 0) return;
            if (waiting + bytes.length > VAUBAN_LIVE_BACKLOG_BYTES) {
                drop();
                onOverflow();
                return;
            }
            waiting += bytes.length;
            queue.push({ bytes: bytes, at: Date.now() });
            pump();
        },
        step: function (step) {
            queue.push({ step: step });
            pump();
        },
        drop: drop
    };
}

// Terminal of an observed SSH session. The grid has the size of the
// owner's terminal; it is never fitted to this page, and keyboard input
// is disabled.
function vaubanLiveSshScreen() {
    // Outside the component: Alpine wraps what a component holds in
    // proxies, and a terminal that reads its own grid through them draws
    // many times slower.
    var terminal = null;
    var writer = null;
    // When the operator last moved in the history, or null: the view then
    // follows the output.
    var browsing = null;
    return {
        _terminal: function () { return terminal; },

        setup: function () {
            if (typeof Terminal === 'undefined' || !this.$refs.terminal) {
                this.finish('The terminal viewer could not be loaded.');
                return false;
            }
            terminal = new Terminal({
                disableStdin: true,
                cursorBlink: false,
                cols: 80,
                rows: 24,
                scrollback: 1000,
                fontSize: 14,
                fontFamily: '"Fira Code", "Monaco", "Menlo", "Ubuntu Mono", monospace',
                theme: { background: '#1e1e1e', foreground: '#d4d4d4', cursor: '#d4d4d4' },
                allowProposedApi: true
            });
            terminal.open(this.$refs.terminal);
            var self = this;
            var browse = function () { browsing = Date.now(); };
            ['wheel', 'pointerdown', 'touchmove', 'keydown'].forEach(function (name) {
                self.$refs.terminal.addEventListener(name, browse, { capture: true, passive: true });
            });
            writer = vaubanTerminalWriter(terminal, function (age) {
                self._drawn(age);
            }, function () {
                self.fail('This page is too slow to follow the output of this session live.');
            });
            return true;
        },

        // Says when the picture is late, and when it no longer is.
        _drawn: function (age) {
            if (this.ended) return;
            this._follow();
            if (!this.behind && age > VAUBAN_LIVE_BEHIND_MS) {
                this.behind = true;
                // A paused view keeps saying why it is paused.
                if (this.state === 'live') this.detail = 'The session prints faster than this page can draw. The view is catching up...';
            } else if (this.behind && age < VAUBAN_LIVE_CAUGHT_UP_MS) {
                this.behind = false;
                if (this.state === 'live') this.detail = '';
            }
        },

        // Keeps the last line in sight. Under heavy output, xterm.js can
        // take its own reset for the operator scrolling to the top, and
        // then stays there. An operator who does scroll is left alone
        // until back at the last line.
        _follow: function () {
            var buffer = terminal.buffer.active;
            if (buffer.viewportY === buffer.baseY) {
                if (browsing !== null && Date.now() - browsing > 1000) browsing = null;
            } else if (browsing === null) {
                terminal.scrollToBottom();
            }
        },

        onSync: function (msg) {
            var cols = msg.cols;
            var rows = msg.rows;
            var self = this;
            if (!writer) return;
            browsing = null;
            // What was queued for the previous initial state is dropped.
            writer.drop();
            writer.step(function (term) {
                term.reset();
                if (cols > 0 && rows > 0) term.resize(cols, rows);
                self.fit();
            });
        },

        onFrame: function (kind, buf) {
            if (!writer) return false;
            if (kind === VAUBAN_LIVE.SSH_SNAPSHOT || kind === VAUBAN_LIVE.SSH_OUTPUT) {
                writer.write(new Uint8Array(buf));
                return true;
            }
            if (kind === VAUBAN_LIVE.SSH_RESIZE && buf.byteLength >= 4) {
                var dv = new DataView(buf);
                var cols = dv.getUint16(0, true);
                var rows = dv.getUint16(2, true);
                var self = this;
                writer.step(function (term) {
                    if (cols > 0 && rows > 0) term.resize(cols, rows);
                    self.fit();
                });
                return true;
            }
            // A kind this viewer does not know: ignored.
            return true;
        },

        // Fullscreen enlarges or shrinks the picture of the grid. The grid
        // itself keeps the size of the owner's terminal.
        fit: function () {
            var host = this.$refs.terminal;
            var box = this.$refs.screen;
            if (!host) return;
            host.style.transform = '';
            if (!this.fullscreen || !box || !terminal || !terminal.element) return;
            var grid = terminal.element.querySelector('.xterm-screen');
            if (!grid || !grid.offsetWidth || !grid.offsetHeight) return;
            var scale = Math.min(box.clientWidth / grid.offsetWidth, box.clientHeight / grid.offsetHeight);
            var left = (box.clientWidth - grid.offsetWidth * scale) / 2;
            var top = (box.clientHeight - grid.offsetHeight * scale) / 2;
            host.style.transformOrigin = '0 0';
            host.style.transform = 'translate(' + left + 'px, ' + top + 'px) scale(' + scale + ')';
        },

        blank: function () {
            if (!terminal || !writer) return;
            writer.drop();
            terminal.reset();
            // What the terminal already held is drawn after this reset:
            // wipe it as well.
            writer.step(function (term) { term.reset(); });
        },

        teardown: function () {
            // The terminal object stays: Alpine may still reference it.
        }
    };
}

// Desktop of an observed RDP session. Decoding is borrowed from the
// owner's viewer (same streams, same decoders); nothing else is: no
// pointer, no keyboard, no capabilities, no resize request.
function vaubanLiveRdpScreen() {
    var decoding = vaubanRdpViewer('');
    var screen = {
        ctx: null,
        decoder: null,
        auxDecoder: null,
        videoMode: false,
        avc444: false,
        _avc444: null,
        _avc444Pending: {},
        _avc444Chain: Promise.resolve(),
        _avc444Failures: 0,
        _videoFrameCount: 0,
        desktopWidth: 1280,
        desktopHeight: 720,
        // PNG pictures are decoded in parallel and drawn in arrival order.
        _drawChain: Promise.resolve(),
        // Snapshot in progress: its tiles, and the regions that arrive
        // meanwhile, are drawn together when the last tile is there.
        _batch: null,
        _batchTimer: null,
        _epoch: 0,

        _initVideoDecoder: decoding._initVideoDecoder,
        _initAvc444: decoding._initAvc444,
        _drawPlain: decoding._drawPlain,
        _avc444Disable: decoding._avc444Disable,
        _avc444Pair: decoding._avc444Pair,
        _handleVideoFrame: decoding._handleVideoFrame,
        _handleAuxFrame: decoding._handleAuxFrame,

        // The canvas is sized by onSync, not by the frames.
        _updateCanvasLayout: function () {
            var canvas = this.$refs.canvas;
            if (!canvas) return;
            if (canvas.width !== this.desktopWidth) canvas.width = this.desktopWidth;
            if (canvas.height !== this.desktopHeight) canvas.height = this.desktopHeight;
        },

        setup: function () {
            var canvas = this.$refs.canvas;
            if (!canvas) {
                this.finish('The desktop viewer could not be loaded.');
                return false;
            }
            this.ctx = canvas.getContext('2d');
            return true;
        },

        _closeDecoders: function () {
            if (this.decoder) { try { this.decoder.close(); } catch (e) { /* ignore */ } }
            if (this.auxDecoder) { try { this.auxDecoder.close(); } catch (e) { /* ignore */ } }
            this.decoder = null;
            this.auxDecoder = null;
            this._avc444 = null;
            var pending = this._avc444Pending;
            this._avc444Pending = {};
            for (var ts in pending) {
                if (pending[ts].main) pending[ts].main.close();
                if (pending[ts].aux) pending[ts].aux.close();
            }
        },

        onSync: function (msg) {
            this._epoch++;
            this._dropBatch();
            this._closeDecoders();
            this.avc444 = false;
            this.videoMode = !!msg.video;
            if (msg.width > 0 && msg.height > 0) {
                this.desktopWidth = msg.width;
                this.desktopHeight = msg.height;
            }
            var canvas = this.$refs.canvas;
            if (canvas) {
                // Setting the size clears the canvas: the new initial
                // state starts from nothing.
                canvas.width = this.desktopWidth;
                canvas.height = this.desktopHeight;
            }
            if (this.videoMode) {
                this._initVideoDecoder();
                if (!this.decoder) {
                    this.fail('This browser cannot decode the video of this session (WebCodecs is not available).');
                    return;
                }
                this.avc444 = !!msg.avc444 && !!this._avc444;
            }
        },

        onFrame: function (kind, buf) {
            var bytes = new Uint8Array(buf);
            if (kind === VAUBAN_LIVE.RDP_VIDEO) {
                if (this.videoMode && this.decoder) this._handleVideoFrame(buf, bytes);
                return true;
            }
            if (kind === VAUBAN_LIVE.RDP_AUX) {
                if (this.videoMode && this.decoder) this._handleAuxFrame(buf, bytes);
                return true;
            }
            if (kind === VAUBAN_LIVE.RDP_REGION) {
                if (bytes.length < 8) return true;
                var region = this._picture(buf, bytes, 0);
                if (this._batch) { this._batch.push(region); return false; }
                this._draw(region);
                return true;
            }
            if (kind === VAUBAN_LIVE.RDP_TILE) {
                if (bytes.length < 9) return true;
                var self = this;
                if (!this._batch) {
                    this._batch = [];
                    // A snapshot that never completes must not hold the
                    // regions back for ever.
                    this._batchTimer = setTimeout(function () { self._flushBatch(); }, 5000);
                }
                this._batch.push(this._picture(buf, bytes, 1));
                if (bytes[0] !== 0) {
                    this._flushBatch();
                    return true;
                }
                return false;
            }
            return true;
        },

        // x, y, width, height (u16 LE) then a PNG, from `offset`.
        _picture: function (buf, bytes, offset) {
            var dv = new DataView(buf);
            var blob = new Blob([bytes.subarray(offset + 8)], { type: 'image/png' });
            var image;
            if (typeof createImageBitmap === 'function') {
                image = createImageBitmap(blob);
            } else {
                image = new Promise(function (resolve, reject) {
                    var img = new Image();
                    var url = URL.createObjectURL(blob);
                    img.onload = function () { URL.revokeObjectURL(url); resolve(img); };
                    img.onerror = function () { URL.revokeObjectURL(url); reject(new Error('png')); };
                    img.src = url;
                });
            }
            // A failed decode is handled when its turn to be drawn comes.
            image.catch(function () { /* handled in _draw */ });
            return {
                x: dv.getUint16(offset, true),
                y: dv.getUint16(offset + 2, true),
                image: image,
                epoch: this._epoch
            };
        },

        _draw: function (picture) {
            var self = this;
            this._drawChain = this._drawChain.then(function () {
                return picture.image;
            }).then(function (image) {
                if (self.ctx && picture.epoch === self._epoch) {
                    self.ctx.drawImage(image, picture.x, picture.y);
                }
                if (image && typeof image.close === 'function') image.close();
            }, function () { /* one undecodable picture: skip it */ });
        },

        _flushBatch: function () {
            var batch = this._batch;
            this._dropBatch();
            if (!batch) return;
            for (var i = 0; i < batch.length; i++) this._draw(batch[i]);
            this.markLive();
        },

        _dropBatch: function () {
            if (this._batchTimer) { clearTimeout(this._batchTimer); this._batchTimer = null; }
            this._batch = null;
        },

        // The stylesheet does it: `.live-screen:fullscreen .live-canvas`.
        fit: function () {},

        blank: function () {
            this._epoch++;
            this._dropBatch();
            var canvas = this.$refs.canvas;
            if (canvas && this.ctx) this.ctx.clearRect(0, 0, canvas.width, canvas.height);
        },

        teardown: function () {
            this._dropBatch();
            this._closeDecoders();
        }
    };
    return screen;
}

// RDP Viewer component (canvas-based remote desktop). A named factory:
// the live observation viewer borrows its decoding methods.
function vaubanRdpViewer(sessionId) {
    var viewer = {
        sessionId: sessionId,
        connected: false,
        error: null,
        ws: null,
        ctx: null,
        decoder: null,
        videoMode: false,
        // AVC444: second decoder, renderer, and frames waiting for
        // their counterpart (keyed by timestamp).
        avc444: false,
        auxDecoder: null,
        _avc444: null,
        _avc444Pending: {},
        _avc444Chain: Promise.resolve(),
        _avc444Failures: 0,
        // The connection is over, and why when another than this user ended it.
        ended: false,
        endedWhy: '',
        desktopWidth: 1280,
        desktopHeight: 720,
        _lastMouseSend: 0,
        _pendingMouseMove: null,
        _mouseThrottleMs: 33,
        _hb: null,

        init: function () {
            var self = this;
            this._hb = vaubanAuthHeartbeat(60000);
            this._hb.start();
            this._fullscreenHandler = function () {
                self.$nextTick(function () {
                    if (document.fullscreenElement) {
                        var w = screen.width;
                        var h = screen.height;
                        w = Math.max(200, w - (w % 2));
                        h = Math.max(200, h - (h % 2));
                        self.sendInput({ type: 'resize', width: w, height: h });
                    } else {
                        self.sendInput({ type: 'resize', width: 1280, height: 720 });
                    }
                    self._updateCanvasLayout();
                    self.$refs.canvas.focus();
                });
            };
            document.addEventListener('fullscreenchange', this._fullscreenHandler);
            // Stuck-modifier fix: when the browser tab or window loses
            // focus (Cmd+Tab, Alt+Tab, tab switch), the keyup events for
            // held modifiers never reach the canvas, so the RDP server
            // believes Shift/Ctrl/Alt/Meta are held forever. Ask the
            // proxy to release every pressed key (Guacamole pattern).
            this._blurHandler = function () { self.releaseKeys(); };
            this._visibilityHandler = function () {
                if (document.visibilityState === 'hidden') self.releaseKeys();
            };
            window.addEventListener('blur', this._blurHandler);
            document.addEventListener('visibilitychange', this._visibilityHandler);
            this.$nextTick(function () { self.connectWs(); });
        },

        destroy: function () {
            if (this._hb) this._hb.stop();
            if (this._fullscreenHandler) document.removeEventListener('fullscreenchange', this._fullscreenHandler);
            if (this._blurHandler) window.removeEventListener('blur', this._blurHandler);
            if (this._visibilityHandler) document.removeEventListener('visibilitychange', this._visibilityHandler);
            if (this._pendingMouseMove) clearTimeout(this._pendingMouseMove);
            if (this.decoder) { try { this.decoder.close(); } catch (e) { /* ignore */ } }
            if (this.ws) this.ws.close(1000, 'Component destroyed');
        },

        _initVideoDecoder: function () {
            var self = this;
            if (typeof VideoDecoder === 'undefined') {
                console.log('[RDP] WebCodecs not available, using PNG fallback');
                return;
            }
            try {
                this.decoder = new VideoDecoder({
                    output: function (frame) {
                        if (self.avc444) {
                            self._avc444Pair('main', frame);
                            return;
                        }
                        self._drawPlain(frame);
                    },
                    error: function (e) {
                        console.error('[RDP] VideoDecoder error:', e);
                    }
                });
                this.decoder.configure({
                    codec: 'avc1.42001f',
                    optimizeForLatency: true
                });
                console.log('[RDP] WebCodecs VideoDecoder initialized');
            } catch (e) {
                console.warn('[RDP] Failed to init VideoDecoder:', e);
                this.decoder = null;
            }
            this._initAvc444();
        },

        _drawPlain: function (frame) {
            if (this.ctx) {
                this.ctx.drawImage(frame, 0, 0, this.desktopWidth, this.desktopHeight);
            }
            frame.close();
        },

        // AVC444 is offered to the server only when this succeeds.
        _initAvc444: function () {
            var self = this;
            this.auxDecoder = null;
            this._avc444 = null;
            if (!this.decoder) return;
            try {
                var renderer = vaubanAvc444Renderer();
                if (!renderer) return;
                this.auxDecoder = new VideoDecoder({
                    output: function (frame) {
                        if (self.avc444) {
                            self._avc444Pair('aux', frame);
                            return;
                        }
                        frame.close();
                    },
                    error: function (e) {
                        console.error('[RDP] auxiliary VideoDecoder error:', e);
                        self._avc444Disable();
                    }
                });
                this.auxDecoder.configure({
                    codec: 'avc1.42001f',
                    optimizeForLatency: true
                });
                this._avc444 = renderer;
            } catch (e) {
                console.warn('[RDP] AVC444 not available:', e);
                this.auxDecoder = null;
                this._avc444 = null;
            }
        },

        // Fall back to the main stream alone (plain 4:2:0).
        _avc444Disable: function () {
            if (!this.avc444) return;
            this.avc444 = false;
            console.warn('[RDP] AVC444 disabled, showing the main stream only');
            var pending = this._avc444Pending;
            this._avc444Pending = {};
            for (var ts in pending) {
                if (pending[ts].main) pending[ts].main.close();
                if (pending[ts].aux) pending[ts].aux.close();
            }
        },

        // Store a decoded frame until its counterpart (same timestamp)
        // is decoded too, then recombine and draw.
        _avc444Pair: function (kind, frame) {
            var self = this;
            var ts = frame.timestamp;
            var pending = this._avc444Pending;
            var entry = pending[ts] || (pending[ts] = {});
            if (entry[kind]) entry[kind].close();
            entry[kind] = frame;

            if (!entry.main || !entry.aux) {
                // A counterpart that never comes must not hold the
                // display back: show stale main frames as they are.
                var keys = Object.keys(pending);
                if (keys.length > 6) {
                    keys.sort(function (a, b) { return a - b; });
                    var old = pending[keys[0]];
                    delete pending[keys[0]];
                    if (old.aux) old.aux.close();
                    if (old.main) this._drawPlain(old.main);
                }
                return;
            }

            delete pending[ts];
            for (var k in pending) {
                if (Number(k) < ts) {
                    if (pending[k].main) pending[k].main.close();
                    if (pending[k].aux) pending[k].aux.close();
                    delete pending[k];
                }
            }
            var main = entry.main;
            var aux = entry.aux;
            this._avc444Chain = this._avc444Chain.then(function () {
                return self._avc444.render(main, aux).then(function (canvas) {
                    self._avc444Failures = 0;
                    if (self.ctx) {
                        self.ctx.drawImage(canvas, 0, 0, self.desktopWidth, self.desktopHeight);
                    }
                    main.close();
                }, function (e) {
                    console.warn('[RDP] AVC444 render failed:', e);
                    self._drawPlain(main);
                    if (++self._avc444Failures >= 3) self._avc444Disable();
                }).then(function () { aux.close(); });
            });
        },

        connectWs: function () {
            var self = this;
            var protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            var wsUrl = protocol + '//' + window.location.host + '/ws/rdp/' + this.sessionId;

            this.ws = new WebSocket(wsUrl);
            this.ws.binaryType = 'arraybuffer';

            this.ws.onopen = function () {
                self.connected = true;
                self.error = null;
                self.ctx = self.$refs.canvas.getContext('2d');
                self.$refs.canvas.focus();

                // The proxy session survives WebSocket reconnects: purge
                // any key state left over from a previous socket.
                self.releaseKeys();

                self._initVideoDecoder();
                if (self.decoder) {
                    self.sendInput({
                        type: 'capabilities',
                        video_codecs: ['avc1.42001f'],
                        avc444: !!self._avc444
                    });
                    console.log('[RDP] Sent H.264 capabilities');
                }
            };

            this._msgCount = 0;
            this._binaryCount = 0;
            this._videoFrameCount = 0;
            this.ws.onmessage = function (event) {
                self._msgCount++;
                if (typeof event.data === 'string') {
                    console.log('[RDP] text msg #' + self._msgCount + ':', event.data.substring(0, 200));
                    try {
                        var msg = JSON.parse(event.data);
                        if (self.handleObservationNotice(msg)) {
                            return;
                        }
                        if (msg.type === 'desktop_size' || msg.type === 'desktop_resize') {
                            self.desktopWidth = msg.width;
                            self.desktopHeight = msg.height;
                            self._updateCanvasLayout();
                            console.log('[RDP] desktop ' + msg.type + ': ' + msg.width + 'x' + msg.height);
                        } else if (msg.type === 'mode' && msg.video) {
                            self.videoMode = true;
                            self.avc444 = !!msg.avc444 && !!self._avc444;
                            console.log('[RDP] Server confirmed H.264 video mode' +
                                (self.avc444 ? ' (AVC444)' : ''));
                        } else if (msg.ended) {
                            self.endedWhy = msg.ended;
                        } else if (msg.error) {
                            self.error = msg.error;
                        }
                    } catch (e) { /* ignore */ }
                    return;
                }
                self._binaryCount++;
                var buf = new Uint8Array(event.data);
                if (buf.length < 8) {
                    console.warn('[RDP] binary too short:', buf.length);
                    return;
                }

                // Discriminate: byte 0 == 0x01 => H.264 video frame, otherwise PNG region
                if (buf[0] === 0x01 && self.decoder && self.videoMode) {
                    self._handleVideoFrame(event.data, buf);
                } else if (buf[0] === 0x02 && self.decoder && self.videoMode) {
                    self._handleAuxFrame(event.data, buf);
                } else {
                    self._handlePngRegion(event.data, buf);
                }
            };

            this.ws.onclose = function (event) {
                self.connected = false;
                self.ended = true;
                self.clearObservationNotice();
                // 4401 = login session expired mid-session. Bounce to
                // /login. Admin termination / user disconnect use 1000
                // and must NOT redirect.
                if (event && event.code === 4401) {
                    window.location.href = '/login?reason=session_expired';
                    return;
                }
                // 4403 = access revoked by an administrator (JIT grant
                // revoked / session cut server-side). The login session
                // is still valid: surface the reason and go back to the
                // asset list -- never to /login, never reconnect.
                if (event && event.code === 4403) {
                    self.error = 'Access revoked by an administrator';
                    window.location.href = '/assets?reason=access_revoked';
                }
            };

            this.ws.onerror = function () {
                self.error = 'Connection error';
                self.connected = false;
            };
        },

        _handleVideoFrame: function (arrayBuf, buf) {
            // Header (10 bytes): type(1) + flags(1) + timestamp_ms(4 LE) + width(2 LE) + height(2 LE)
            if (buf.length < 10) return;
            var dv = new DataView(arrayBuf);
            var flags = buf[1];
            var isKeyframe = (flags & 0x01) !== 0;
            var timestampMs = dv.getUint32(2, true);
            var width = dv.getUint16(6, true);
            var height = dv.getUint16(8, true);
            var nalData = buf.slice(10);

            if (width !== this.desktopWidth || height !== this.desktopHeight) {
                this.desktopWidth = width;
                this.desktopHeight = height;
                this._updateCanvasLayout();
                if (this.decoder) {
                    this.decoder.configure({
                        codec: 'avc1.42001f',
                        codedWidth: width,
                        codedHeight: height,
                        optimizeForLatency: true
                    });
                }
                if (this.auxDecoder && this.avc444) {
                    this.auxDecoder.configure({
                        codec: 'avc1.42001f',
                        codedWidth: width,
                        codedHeight: height,
                        optimizeForLatency: true
                    });
                }
            }

            this._videoFrameCount++;
            if (this._videoFrameCount <= 10 || this._videoFrameCount % 60 === 0) {
                console.log('[RDP] H.264 frame #' + this._videoFrameCount +
                    ' key=' + isKeyframe + ' ' + width + 'x' + height +
                    ' ' + nalData.length + 'B ts=' + timestampMs + 'ms');
            }

            try {
                var chunk = new EncodedVideoChunk({
                    type: isKeyframe ? 'key' : 'delta',
                    timestamp: timestampMs * 1000,
                    data: nalData
                });
                this.decoder.decode(chunk);
            } catch (e) {
                console.error('[RDP] decode error:', e);
            }
        },

        _handleAuxFrame: function (arrayBuf, buf) {
            // Header (6 bytes): type(1) + flags(1) + timestamp_ms(4 LE).
            // Same timestamp as the main frame it completes.
            if (!this.avc444 || !this.auxDecoder) return;
            var dv = new DataView(arrayBuf);
            var isKeyframe = (buf[1] & 0x01) !== 0;
            var timestampMs = dv.getUint32(2, true);
            try {
                this.auxDecoder.decode(new EncodedVideoChunk({
                    type: isKeyframe ? 'key' : 'delta',
                    timestamp: timestampMs * 1000,
                    data: buf.slice(6)
                }));
            } catch (e) {
                console.error('[RDP] auxiliary decode error:', e);
                this._avc444Disable();
            }
        },

        _handlePngRegion: function (arrayBuf, buf) {
            var dv = new DataView(arrayBuf);
            var x = dv.getUint16(0, true);
            var y = dv.getUint16(2, true);
            var w = dv.getUint16(4, true);
            var h = dv.getUint16(6, true);
            var pngSize = buf.length - 8;

            if (this._binaryCount <= 30 || this._binaryCount % 50 === 0) {
                console.log('[RDP] PNG #' + this._binaryCount +
                    ' x=' + x + ' y=' + y + ' w=' + w + ' h=' + h +
                    ' png=' + pngSize + 'B');
            }

            var self = this;
            var blob = new Blob([buf.slice(8)], { type: 'image/png' });
            var img = new Image();
            var blobUrl = URL.createObjectURL(blob);
            img.onload = function () {
                if (self.ctx) {
                    self.ctx.drawImage(img, x, y);
                }
                URL.revokeObjectURL(blobUrl);
            };
            img.onerror = function () {
                console.error('[RDP] PNG decode FAILED #' + self._binaryCount +
                    ' size=' + pngSize + 'B');
                URL.revokeObjectURL(blobUrl);
            };
            img.src = blobUrl;
        },

        _updateCanvasLayout: function () {
            var canvas = this.$refs.canvas;
            if (!canvas) return;
            if (document.fullscreenElement) {
                var vw = window.innerWidth;
                var vh = window.innerHeight;
                var dw = this.desktopWidth;
                var dh = this.desktopHeight;
                if (dw > 0 && dh > 0) {
                    var scale = Math.min(vw / dw, vh / dh);
                    canvas.style.width = Math.floor(dw * scale) + 'px';
                    canvas.style.height = Math.floor(dh * scale) + 'px';
                }
            } else {
                canvas.style.width = '';
                canvas.style.height = '';
            }
        },

        sendInput: function (input) {
            if (this.ws && this.ws.readyState === WebSocket.OPEN) {
                this.ws.send(JSON.stringify(input));
            }
        },

        onMouseMove: function (e) {
            var self = this;
            this._hb.mark();
            var now = Date.now();
            var rect = this.$refs.canvas.getBoundingClientRect();
            var scaleX = this.desktopWidth / rect.width;
            var scaleY = this.desktopHeight / rect.height;
            var payload = {
                type: 'mouse_move',
                x: Math.round((e.clientX - rect.left) * scaleX),
                y: Math.round((e.clientY - rect.top) * scaleY)
            };
            if (this._pendingMouseMove) clearTimeout(this._pendingMouseMove);
            if (now - this._lastMouseSend >= this._mouseThrottleMs) {
                this._lastMouseSend = now;
                this.sendInput(payload);
            } else {
                this._pendingMouseMove = setTimeout(function () {
                    self._lastMouseSend = Date.now();
                    self._pendingMouseMove = null;
                    self.sendInput(payload);
                }, this._mouseThrottleMs - (now - this._lastMouseSend));
            }
        },

        onMouseDown: function (e) {
            this._hb.mark();
            var rect = this.$refs.canvas.getBoundingClientRect();
            var scaleX = this.desktopWidth / rect.width;
            var scaleY = this.desktopHeight / rect.height;
            this.sendInput({
                type: 'mouse_button',
                button: e.button,
                pressed: true,
                x: Math.round((e.clientX - rect.left) * scaleX),
                y: Math.round((e.clientY - rect.top) * scaleY)
            });
        },

        onMouseUp: function (e) {
            this._hb.mark();
            var rect = this.$refs.canvas.getBoundingClientRect();
            var scaleX = this.desktopWidth / rect.width;
            var scaleY = this.desktopHeight / rect.height;
            this.sendInput({
                type: 'mouse_button',
                button: e.button,
                pressed: false,
                x: Math.round((e.clientX - rect.left) * scaleX),
                y: Math.round((e.clientY - rect.top) * scaleY)
            });
        },

        onWheel: function (e) {
            this._hb.mark();
            this.sendInput({
                type: 'mouse_wheel',
                delta_x: Math.round(e.deltaX),
                delta_y: Math.round(e.deltaY)
            });
        },

        onKeyDown: function (e) {
            this._hb.mark();
            this.sendInput({
                type: 'key',
                code: e.code,
                key: e.key,
                pressed: true,
                shift: e.shiftKey,
                ctrl: e.ctrlKey,
                alt: e.altKey,
                meta: e.metaKey,
                // Lock-key states so the proxy can emit an RDP
                // Synchronize Event when they drift out of sync.
                caps_lock: e.getModifierState('CapsLock'),
                num_lock: e.getModifierState('NumLock'),
                scroll_lock: e.getModifierState('ScrollLock')
            });
        },

        // Ask the proxy to release every held key/button. Sent on focus
        // loss and WS (re)open; deliberately NOT marked as heartbeat
        // activity (a blur is the user leaving, not interacting).
        releaseKeys: function () {
            this.sendInput({ type: 'release_keys' });
        },

        onKeyUp: function (e) {
            this._hb.mark();
            this.sendInput({
                type: 'key',
                code: e.code,
                key: e.key,
                pressed: false,
                shift: e.shiftKey,
                ctrl: e.ctrlKey,
                alt: e.altKey,
                meta: e.metaKey
            });
        },

        toggleFullscreen: function () {
            var self = this;
            if (document.fullscreenElement) {
                document.exitFullscreen();
            } else {
                this.$refs.container.requestFullscreen().then(function () {
                    self.$nextTick(function () { self.$refs.canvas.focus(); });
                });
            }
        },

        disconnect: function () {
            if (this.ws) this.ws.close(1000, 'User disconnected');
            window.location.href = '/assets';
        }
    };
    var notice = vaubanObservationNotice();
    for (var key in notice) viewer[key] = notice[key];
    return viewer;
}

document.addEventListener('alpine:init', function () {
    // Global store for JIT access request modal (issue #34).
    //
    // Per-asset data flows through this store: the per-row "Request"
    // button on /assets calls `open(uuid, type, requireMfa)`, the
    // modal's hidden form fields read `:value="$store.accessModal.*"`,
    // and the TOTP block is conditionally rendered with
    // `<template x-if="$store.accessModal.require_mfa">`. Issue #34
    // moved the modal off the now-removed `/assets/{uuid}` detail
    // page so non-approved users no longer fetch description / dates
    // / ssh-host-key fingerprint just to submit a request.
    Alpine.store('accessModal', {
        show: false,
        asset_uuid: '',
        asset_type: '',
        require_mfa: false,
        // Session type asked for, when the caller names one. An SSH asset
        // serves two: `ssh` (terminal) and `sftp` (file transfer). The
        // asset type alone does not say which is requested.
        session_type: '',
        open: function (uuid, type, requireMfa) {
            this.asset_uuid = String(uuid || '');
            this.asset_type = String(type || '');
            this.require_mfa = !!requireMfa;
            this.session_type = '';
            this.show = true;
        },
        // As `open`, for a session type the asset type does not imply
        // (`sftp` on an SSH asset).
        openFor: function (uuid, type, requireMfa, sessionType) {
            this.open(uuid, type, requireMfa);
            this.session_type = String(sessionType || '');
        },
        // The session type a request is filed under: the one the caller
        // named, else the one the asset type implies. An industrial asset
        // has one asset type per protocol (iacs_modbus, iacs_opcua, ...)
        // and a single session type; SSH, RDP and MCP use their own name.
        sessionType: function () {
            if (this.session_type) {
                return this.session_type;
            }
            return this.asset_type.indexOf('iacs_') === 0 ? 'iacs_tunnel' : this.asset_type;
        },
    });

    // Global store for the SFTP access modal.
    //
    // `open(url, label)` takes the issuance URL of an asset or of a
    // terminal session. The secret the server returns is rendered by
    // the server into the modal and is never held here: closing the
    // modal empties the element that shows it.
    Alpine.store('sftpModal', {
        show: false,
        url: '',
        label: '',
        totp_code: '',
        issued: false,
        open: function (url, label) {
            this.url = String(url || '');
            this.label = label ? '\u2014 ' + String(label) : '';
            this.totp_code = '';
            this.issued = false;
            this.clearResult();
            this.show = true;
        },
        close: function () {
            this.show = false;
            this.totp_code = '';
            this.issued = false;
            this.clearResult();
        },
        clearResult: function () {
            var result = document.getElementById('sftp-mandate-result');
            if (result) {
                result.textContent = '';
            }
        },
    });

    // Global store for the SQL access modal. Same contract as the SFTP
    // one: `open(url, label)` takes the issuance URL of an asset, and
    // the secret the server returns is rendered by the server into the
    // modal and is never held here.
    Alpine.store('dbModal', {
        show: false,
        url: '',
        label: '',
        totp_code: '',
        issued: false,
        open: function (url, label) {
            this.url = String(url || '');
            this.label = label ? '\u2014 ' + String(label) : '';
            this.totp_code = '';
            this.issued = false;
            this.clearResult();
            this.show = true;
        },
        close: function () {
            this.show = false;
            this.totp_code = '';
            this.issued = false;
            this.clearResult();
        },
        clearResult: function () {
            var result = document.getElementById('db-mandate-result');
            if (result) {
                result.textContent = '';
            }
        },
    });

    // Global store for connection justification modal (SEC-03 + issue #34).
    //
    // Per-asset data flows through this store: the per-row "Connect"
    // button (when `require_justification` is on) calls
    // `open(uuid, type)`. The form submit uses
    // `htmx.ajax('POST', $store.justificationModal.connectUrl(), {source: $el, swap: 'none'})`
    // because Alpine `:hx-post` bindings don't compose reliably with
    // the HTMX form submit handler that's already cached at
    // template scan time. The programmatic `htmx.ajax()` path keeps
    // the full htmx-request lifecycle (HX-Redirect, HX-Trigger,
    // hx-indicator, htmx:after-request) so behaviour is identical
    // to a static `hx-post` form.
    //
    // The same modal asks for the authenticator code when the access
    // rule requires MFA (`require_mfa`), with or without the
    // justification field (`need_justification`, on by default so the
    // two-argument callers keep their behaviour). MCP never shows the
    // code field: its handler checks the login session's second factor.
    Alpine.store('justificationModal', {
        show: false,
        asset_uuid: '',
        asset_type: '',
        require_mfa: false,
        need_justification: true,
        totp_code: '',
        open: function (uuid, type, requireMfa, needJustification) {
            this.asset_uuid = String(uuid || '');
            this.asset_type = String(type || '');
            this.require_mfa = !!requireMfa && this.asset_type !== 'mcp';
            this.need_justification =
                needJustification === undefined ? true : !!needJustification;
            this.totp_code = '';
            this.show = true;
        },
        // Single source of truth for the SSH / RDP / MCP endpoint switch.
        // Mirrors the static `hx-post` form on rows that don't
        // require justification (asset_list.html). MCP always opens
        // this modal, so a missing `connect-mcp` branch posts the
        // visit to the SSH handler.
        connectUrl: function () {
            var path = 'connect';
            if (this.asset_type === 'rdp') {
                path = 'connect-rdp';
            } else if (this.asset_type === 'mcp') {
                path = 'connect-mcp';
            } else if (this.asset_type === 'iacs') {
                path = 'connect-iacs';
            }
            return '/assets/' + encodeURIComponent(this.asset_uuid) + '/' + path;
        },
    });

    // Global store for the styled delete-confirmation modal (BUG-12 / issue #19).
    //
    // Why a store and not a `Alpine.data` component?
    //   The modal is a singleton rendered ONCE in base.html, but every
    //   destructive form scattered across the templates needs to open it.
    //   A store gives us one instance + global access via `$store`.
    //
    // How it integrates with HTMX:
    //   Each destructive form attaches `@htmx:confirm.prevent` that calls
    //   `$store.deleteConfirm.openWith({ title, message, sourceEvent: $event })`.
    //   `htmx:confirm` is the official HTMX hook for async confirmation flows
    //   (https://htmx.org/events/#htmx:confirm). Calling preventDefault on the
    //   listener stops HTMX's default `window.confirm()` action; calling
    //   `event.detail.issueRequest(true)` later (from `confirm()` below)
    //   tells HTMX to proceed *without* re-firing the confirmation chain.
    //
    // The `true` argument is critical (BUG-12 follow-up). HTMX's
    // `issueRequest(skipConfirmation)` checks `skipConfirmation !== true &&
    // question` before sending the request — if `hx-confirm` is set on the
    // form (it is, as our defense-in-depth fallback) and we call
    // `issueRequest()` with no arg, HTMX re-prompts via `window.confirm()`.
    // The user then sees BOTH the styled Alpine modal *and* a native
    // browser dialog. Passing `true` skips that second prompt while keeping
    // the `hx-confirm` attribute available for the JS-off / Alpine-broken
    // fallback path.
    //
    // Fallback when this store fails to register (Alpine asset 404, JS off,
    // or a CSP that strips inline event handlers): the form still carries
    // a plain `hx-confirm` attribute, so HTMX falls back to a native
    // `window.confirm()` dialog instead of silently destroying data.
    Alpine.store('deleteConfirm', {
        open: false,
        title: '',
        message: '',
        confirmLabel: 'Delete',
        sourceEvent: null,
        openWith: function (opts) {
            this.title = (opts && opts.title) || 'Confirm';
            this.message = (opts && opts.message) || 'Are you sure?';
            this.confirmLabel = (opts && opts.confirmLabel) || 'Delete';
            this.sourceEvent = (opts && opts.sourceEvent) || null;
            this.open = true;
        },
        confirm: function () {
            // Snapshot the source event before clearing state so a stray
            // re-render can't null it out mid-flight.
            var ev = this.sourceEvent;
            this.open = false;
            this.sourceEvent = null;
            if (ev && ev.detail && typeof ev.detail.issueRequest === 'function') {
                // `true` = skipConfirmation: bypass HTMX's `hx-confirm`
                // re-prompt. See block comment above.
                ev.detail.issueRequest(true);
            }
        },
        cancel: function () {
            this.open = false;
            this.sourceEvent = null;
        }
    });

    // CSRF helper: reads token from cookie and keeps inputs synced
    Alpine.data('csrf', function () {
        return {
            token: '',
            init: function () {
                this.refreshToken();
            },
            refreshToken: function () {
                var match = document.cookie.match(/(?:^|;\s*)__vauban_csrf=([^;]*)/);
                this.token = match ? match[1] : '';
            }
        };
    });

    // Scopes of a new API key: "provision" is used alone. Ticking it unticks
    // the others, and ticking another unticks it. The server refuses the two
    // together whatever the page does.
    Alpine.data('keyScopes', function () {
        return {
            picked: function (ev) {
                if (!ev.target.checked) { return; }
                var alone = ev.target.value === 'provision';
                this.$root.querySelectorAll('input[name="scopes"]').forEach(function (box) {
                    if (box !== ev.target && (alone || box.value === 'provision')) {
                        box.checked = false;
                    }
                });
            }
        };
    });

    // IACS tunnel status page component (sessions/iacs_tunnel_status.html).
    //
    // Registered here (external file) and NOT in an inline <script>
    // block: the CSP is `script-src 'self' 'unsafe-eval'` -- no
    // 'unsafe-inline' -- so an inline registration never executes and
    // every x-data/x-show on the page throws
    // "Can't find variable: iacsTunnelStatus".
    //
    // Drives three live surfaces on the status page:
    //   * the state pill (waiting_client -> ews_connected ->
    //     tunnel_active -> terminated/expired) via the
    //     /ws/session/{uuid} push feed;
    //   * the bytes in/out + duration counters (tunnel_stats);
    //   * the waiting countdown (runs while waiting_client AND
    //     ews_connected -- an authenticated-but-silent EWS is still
    //     reaped). The seed is computed server-side from the
    //     watchdog's anchor (created_at pre-auth, connected_at
    //     post-auth) + waiting_client_ttl_seconds; -1 means "no
    //     countdown" (TTL disabled or not waiting). On a live
    //     ews_connected push the TTL restarts server-side, so the
    //     countdown re-arms at the full TTL (opts.ttlSeconds). At
    //     zero the pill flips to `expired` locally (optimistic
    //     guess); the authoritative signal stays server-side -- a
    //     late ews_connected/tunnel_active push recovers the pill, a
    //     tunnel_closed push (watchdog reap via proxy-iacs)
    //     finalizes it.
    Alpine.data('iacsTunnelStatus', function (opts) {
        return {
            status: opts.initialStatus,
            sessionUuid: opts.sessionUuid,
            peerIp: '',
            bytesIn: 0,
            bytesOut: 0,
            startedAt: null,
            duration: '',
            ws: null,
            durationTimer: null,
            remaining: opts.remainingSeconds,
            ttl: (typeof opts.ttlSeconds === 'number') ? opts.ttlSeconds : -1,
            countdownTimer: null,
            // Twin of ws_vocab::ClientStatus::is_waiting.
            isWaiting: function () {
                return this.status === 'waiting_client' || this.status === 'ews_connected';
            },
            init: function () {
                if (this.status === 'tunnel_active') {
                    this.startedAt = Date.now();
                    this.startDurationTimer();
                }
                if (this.isWaiting() && this.remaining >= 0) {
                    this.startCountdown();
                }
                var proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
                var url = proto + '//' + window.location.host + '/ws/session/' + this.sessionUuid;
                var self = this;
                try {
                    this.ws = new WebSocket(url);
                    this.ws.onmessage = function (ev) { self.handle(ev.data); };
                    this.ws.onerror = function () {};
                } catch (e) { /* swallow: status page still useful without WS */ }
            },
            // Twin of services::iacs_tunnel::ws_vocab::ClientState::
            // apply_event -- the transition table lives there (unit +
            // proptest coverage) and MUST stay in lock-step with this
            // function. Both wire emitters (in-process dev sshd AND
            // the privsep proxy pump in ipc/proxy_iacs.rs) speak this
            // exact vocabulary; pinned by tests/web/iacs_ws_vocab_test.rs.
            handle: function (raw) {
                var msg;
                try { msg = JSON.parse(raw); } catch (e) { return; }
                if (!msg || !msg.type) return;
                if (msg.type === 'ews_connected') {
                    // Lifecycle rank is monotone: never demote an
                    // active tunnel, never resurrect a terminated
                    // one. 'expired' is only the local optimistic
                    // guess, so the authenticated push recovers it.
                    if (this.status === 'terminated' || this.status === 'tunnel_active') return;
                    if (msg.peer_ip) this.peerIp = msg.peer_ip;
                    if (this.status !== 'ews_connected') {
                        // The reap TTL restarted server-side
                        // (anchored on the auth moment): re-arm the
                        // countdown at the full TTL. Idempotence: a
                        // re-delivered event must not reset it.
                        if (this.ttl >= 0) this.remaining = this.ttl;
                        this.status = 'ews_connected';
                        this.startCountdown();
                    }
                } else if (msg.type === 'tunnel_active') {
                    // Terminated is authoritative-final: a replayed
                    // activation must not resurrect a closed tunnel.
                    // 'expired' is only the local optimistic guess at
                    // countdown zero, so activation DOES recover it.
                    if (this.status === 'terminated') return;
                    this.stopCountdown();
                    if (msg.peer_ip) this.peerIp = msg.peer_ip;
                    if (this.status !== 'tunnel_active') {
                        // Idempotence: a re-delivered activation must
                        // not reset the duration wall-clock anchor.
                        this.startedAt = Date.now();
                    }
                    this.status = 'tunnel_active';
                    this.startDurationTimer();
                } else if (msg.type === 'tunnel_stats') {
                    if (typeof msg.bytes_in === 'number') this.bytesIn = msg.bytes_in;
                    if (typeof msg.bytes_out === 'number') this.bytesOut = msg.bytes_out;
                } else if (msg.type === 'tunnel_closed') {
                    this.status = 'terminated';
                    if (typeof msg.bytes_in === 'number') this.bytesIn = msg.bytes_in;
                    if (typeof msg.bytes_out === 'number') this.bytesOut = msg.bytes_out;
                    this.stopDurationTimer();
                    this.stopCountdown();
                }
                // Any other type: no lifecycle transition (fail-safe
                // against future message types on the same channel).
            },
            startCountdown: function () {
                if (this.countdownTimer) return;
                if (this.remaining <= 0) { this.expireNow(); return; }
                var self = this;
                this.countdownTimer = setInterval(function () {
                    if (!self.isWaiting()) { self.stopCountdown(); return; }
                    self.remaining -= 1;
                    if (self.remaining <= 0) { self.remaining = 0; self.expireNow(); }
                }, 1000);
            },
            stopCountdown: function () {
                if (this.countdownTimer) { clearInterval(this.countdownTimer); this.countdownTimer = null; }
            },
            expireNow: function () {
                this.stopCountdown();
                this.status = 'expired';
            },
            formatCountdown: function (s) {
                // Twin of services::iacs_tunnel::format_countdown_label --
                // keep the two in lock-step (M:SS below one hour,
                // H:MM:SS above).
                if (s === null || s < 0) return '';
                var h = Math.floor(s / 3600);
                var m = Math.floor((s % 3600) / 60);
                var sec = s % 60;
                var pad = function (n) { return String(n).padStart(2, '0'); };
                return h > 0 ? h + ':' + pad(m) + ':' + pad(sec) : m + ':' + pad(sec);
            },
            startDurationTimer: function () {
                if (this.durationTimer) return;
                var self = this;
                var tick = function () {
                    if (!self.startedAt) return;
                    var s = Math.floor((Date.now() - self.startedAt) / 1000);
                    var h = Math.floor(s / 3600);
                    var m = Math.floor((s % 3600) / 60);
                    var sec = s % 60;
                    self.duration = (h > 0 ? h + 'h ' : '') + (m > 0 || h > 0 ? m + 'm ' : '') + sec + 's';
                };
                tick();
                this.durationTimer = setInterval(tick, 1000);
            },
            stopDurationTimer: function () {
                if (this.durationTimer) { clearInterval(this.durationTimer); this.durationTimer = null; }
            },
            formatBytes: function (n) {
                if (!n) return '0 B';
                var u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
                var v = n, i = 0;
                while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
                return v.toFixed(i === 0 ? 0 : 1) + ' ' + u[i];
            }
        };
    });

    // SSH Terminal component (requires xterm.js loaded)
    Alpine.data('sshTerminal', function (sessionId) {
        var notice = vaubanObservationNotice();
        return {
            observerCount: notice.observerCount,
            observationText: notice.observationText,
            handleObservationNotice: notice.handleObservationNotice,
            clearObservationNotice: notice.clearObservationNotice,
            sessionId: sessionId,
            status: 'disconnected',
            statusText: 'Disconnected',
            endedWhy: '',
            term: null,
            ws: null,
            fitAddon: null,
            reconnectAttempts: 0,
            maxReconnectAttempts: 5,
            _hb: null,

            init: function () {
                var self = this;
                this._hb = vaubanAuthHeartbeat(60000);
                this._hb.start();
                this.$nextTick(function () { self.initTerminal(); });
            },

            initTerminal: function () {
                if (typeof Terminal === 'undefined') {
                    console.error('Terminal not loaded');
                    return;
                }
                if (!this.$refs.terminal) {
                    console.error('Terminal ref not found');
                    return;
                }

                this.term = new Terminal({
                    cursorBlink: true,
                    fontSize: 14,
                    fontFamily: '"Fira Code", "Monaco", "Menlo", "Ubuntu Mono", monospace',
                    theme: {
                        background: '#1e1e1e',
                        foreground: '#d4d4d4',
                        cursor: '#d4d4d4',
                        cursorAccent: '#1e1e1e',
                        selectionBackground: '#264f78',
                        black: '#000000',
                        red: '#cd3131',
                        green: '#0dbc79',
                        yellow: '#e5e510',
                        blue: '#2472c8',
                        magenta: '#bc3fbc',
                        cyan: '#11a8cd',
                        white: '#e5e5e5',
                        brightBlack: '#666666',
                        brightRed: '#f14c4c',
                        brightGreen: '#23d18b',
                        brightYellow: '#f5f543',
                        brightBlue: '#3b8eea',
                        brightMagenta: '#d670d6',
                        brightCyan: '#29b8db',
                        brightWhite: '#e5e5e5'
                    },
                    allowProposedApi: true
                });

                this.fitAddon = new FitAddon.FitAddon();
                this.term.loadAddon(this.fitAddon);
                this.term.loadAddon(new WebLinksAddon.WebLinksAddon());
                this.term.open(this.$refs.terminal);

                var self = this;
                setTimeout(function () {
                    self.fitAddon.fit();
                    self.sendResize();
                }, 50);

                this.term.onData(function (data) {
                    self._hb.mark();
                    if (self.ws && self.ws.readyState === WebSocket.OPEN) {
                        self.ws.send(data);
                    }
                });

                this._resizeHandler = function () { self.handleResize(); };
                this._fullscreenHandler = function () {
                    setTimeout(function () { self.handleResize(); }, 100);
                };
                window.addEventListener('resize', this._resizeHandler);
                document.addEventListener('fullscreenchange', this._fullscreenHandler);

                this.connect(this.sessionId);
            },

            destroy: function () {
                if (this._hb) this._hb.stop();
                if (this._resizeHandler) window.removeEventListener('resize', this._resizeHandler);
                if (this._fullscreenHandler) document.removeEventListener('fullscreenchange', this._fullscreenHandler);
                if (this.ws) this.ws.close(1000, 'Component destroyed');
                if (this.term) this.term.dispose();
            },

            setStatus: function (status, text) {
                this.status = status;
                this.statusText = text;
            },

            connect: function (sessionId) {
                var self = this;
                var protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
                var wsUrl = protocol + '//' + window.location.host + '/ws/terminal/' + sessionId;

                this.setStatus('connecting', 'Connecting...');
                this.term.write('\r\n\x1b[33mConnecting to SSH session...\x1b[0m\r\n');

                this.ws = new WebSocket(wsUrl);
                this.ws.binaryType = 'arraybuffer';

                this.ws.onopen = function () {
                    self.setStatus('connected', 'Connected');
                    self.term.write('\x1b[32mConnected!\x1b[0m\r\n\r\n');
                    self.reconnectAttempts = 0;
                    self.sendResize();
                };

                this.ws.onmessage = function (event) {
                    if (event.data instanceof ArrayBuffer) {
                        self.term.write(new Uint8Array(event.data));
                    } else {
                        try {
                            var msg = JSON.parse(event.data);
                            if (self.handleObservationNotice(msg)) {
                                return;
                            }
                            if (msg.error) {
                                self.term.write('\r\n\x1b[31mError: ' + msg.error + '\x1b[0m\r\n');
                            }
                            if (msg.ended) {
                                self.endedWhy = msg.ended;
                            }
                        } catch (e) {
                            self.term.write(event.data);
                        }
                    }
                };

                this.ws.onclose = function (event) {
                    // Another than this user ended it: the server said why.
                    self.setStatus('disconnected', self.endedWhy || 'Disconnected');
                    self.clearObservationNotice();
                    self.term.write('\r\n\x1b[31mConnection closed.\x1b[0m\r\n');
                    if (self.endedWhy) {
                        self.term.write('\x1b[31m' + self.endedWhy + '\x1b[0m\r\n');
                    }

                    // 4401 = login session expired mid-session (server-side
                    // re-validation). Bounce to /login like the HTTP path.
                    // NOT triggered by admin termination / user disconnect,
                    // which close with code 1000.
                    if (event.code === 4401) {
                        window.location.href = '/login?reason=session_expired';
                        return;
                    }

                    // 4403 = access revoked by an administrator (JIT grant
                    // revoked / session cut server-side). The login session
                    // is still valid: show the reason and go back to the
                    // asset list -- never to /login, never reconnect.
                    if (event.code === 4403) {
                        self.term.write('\r\n\x1b[31mAccess revoked by an administrator.\x1b[0m\r\n');
                        window.location.href = '/assets?reason=access_revoked';
                        return;
                    }

                    if (self.reconnectAttempts < self.maxReconnectAttempts && event.code !== 1000) {
                        self.reconnectAttempts++;
                        var delay = Math.min(1000 * Math.pow(2, self.reconnectAttempts), 30000);
                        self.term.write('\x1b[33mReconnecting in ' + (delay / 1000) + 's... (attempt ' + self.reconnectAttempts + '/' + self.maxReconnectAttempts + ')\x1b[0m\r\n');
                        setTimeout(function () { self.connect(sessionId); }, delay);
                    }
                };

                this.ws.onerror = function () {
                    self.term.write('\r\n\x1b[31mConnection error.\x1b[0m\r\n');
                };
            },

            sendResize: function () {
                if (this.ws && this.ws.readyState === WebSocket.OPEN && this.fitAddon) {
                    var dims = this.fitAddon.proposeDimensions();
                    if (dims) {
                        this.ws.send(JSON.stringify({ type: 'resize', cols: dims.cols, rows: dims.rows }));
                    }
                }
            },

            handleResize: function () {
                if (this.fitAddon) {
                    this.fitAddon.fit();
                    this.sendResize();
                }
            },

            toggleFullscreen: function () {
                var self = this;
                if (document.fullscreenElement) {
                    document.exitFullscreen();
                } else {
                    this.$refs.container.requestFullscreen().then(function () {
                        setTimeout(function () { self.handleResize(); }, 100);
                    });
                }
            },

            disconnect: function () {
                this.reconnectAttempts = this.maxReconnectAttempts;
                if (this.ws) this.ws.close(1000, 'User disconnected');
                window.location.href = '/assets';
            }
        };
    });

    Alpine.data('rdpViewer', vaubanRdpViewer);

    // Live observation viewers (operator side, read-only).
    Alpine.data('liveSshViewer', function () {
        return vaubanLiveViewer(vaubanLiveSshScreen());
    });
    Alpine.data('liveRdpViewer', function () {
        return vaubanLiveViewer(vaubanLiveRdpScreen());
    });
});

// ── HTMX event handlers ──────────────────────────────────────────────────────
// Wrapped in DOMContentLoaded because this script is loaded in <head>,
// before <body> exists.  Without the wrapper, document.body is null
// and addEventListener would throw.

document.addEventListener('DOMContentLoaded', function () {
    // Toast notification handler
    document.body.addEventListener('showToast', function (evt) {
        var detail = evt.detail || {};
        var alpineData = Alpine.$data(document.body);
        if (alpineData && alpineData.addNotification) {
            alpineData.addNotification({
                title: detail.type === 'error' ? 'Error' : (detail.type === 'success' ? 'Success' : 'Info'),
                message: detail.message || 'An error occurred',
                level: detail.type || 'error'
            });
        }
    });

    // Redirect handler for HTMX responses
    document.body.addEventListener('redirectTo', function (evt) {
        var detail = evt.detail || {};
        if (detail.url) {
            window.location.href = detail.url;
        }
    });

    // JIT access modal trigger from SSH/RDP handlers
    // (HX-Trigger: show-access-request-modal).
    //
    // Issue #34 - the legacy `HX-Redirect` to
    // `/assets/{uuid}#request-access` was replaced by the SSH/RDP
    // handlers emitting an `HX-Trigger` whose payload carries the
    // asset_uuid, asset_type, require_mfa fields the modal needs.
    // This avoids the page-load detour through the now-removed
    // `/assets/{uuid}` detail page (information leak surface).
    //
    // Backward compatibility: if `event.detail` is empty (legacy
    // payload-less trigger), the modal still opens but with empty
    // store fields -- the form will then fail validation rather
    // than submit with stale data.
    document.body.addEventListener('show-access-request-modal', function (evt) {
        if (typeof Alpine === 'undefined' || !Alpine.store('accessModal')) {
            return;
        }
        var store = Alpine.store('accessModal');
        var detail = evt.detail || {};
        if (typeof store.open === 'function' && detail.asset_uuid) {
            if (detail.session_type && typeof store.openFor === 'function') {
                store.openFor(
                    detail.asset_uuid,
                    detail.asset_type || '',
                    !!detail.require_mfa,
                    detail.session_type
                );
            } else {
                store.open(detail.asset_uuid, detail.asset_type || '', !!detail.require_mfa);
            }
        } else {
            store.show = true;
        }
    });

    // Authenticator code prompt from the SSH / RDP / IACS open handlers
    // (HX-Trigger: show-connect-mfa-modal), sent when the access rule
    // requires MFA and the request carried no code. Deferred by one
    // task: when the request came from the modal itself, its
    // `htmx:after-request` handler closes it right after this event.
    document.body.addEventListener('show-connect-mfa-modal', function (evt) {
        if (typeof Alpine === 'undefined' || !Alpine.store('justificationModal')) {
            return;
        }
        var detail = evt.detail || {};
        if (!detail.asset_uuid) {
            return;
        }
        setTimeout(function () {
            Alpine.store('justificationModal').open(
                detail.asset_uuid,
                detail.asset_type || '',
                true,
                !!detail.need_justification
            );
        }, 0);
    });

    // Issue #34 -- the legacy hash-router has been removed along
    // with the `/assets/{uuid}` detail page. The two modaux are
    // now driven entirely by per-row buttons on `/assets` (no
    // nav, no hash, no client-side policy data island). Any old
    // bookmark pointing at the legacy URL lands on a 410 Gone
    // served by `gone_asset_user_view` and the user is invited
    // to go back to `/assets`.
});
