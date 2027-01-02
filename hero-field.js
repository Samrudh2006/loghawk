// The hero field: a WebGL canvas of log lines drifting upward behind the statement.
//
// It draws a field of hairlines - one per log row - each with its own length, drift and a rare row
// in the accent colour. Nothing here is a number the page claims: the canvas carries no statistic
// and says nothing about a run, which is why it can be decoration without being a claim.
//
// Three rules it keeps, because a hero that ignores them is a hero that breaks the page:
//   * prefers-reduced-motion draws one frame and stops. A background that keeps moving cannot be
//     turned off with a setting is the setting not existing.
//   * no WebGL context means the canvas hides itself and the CSS hero stays exactly as it was; the
//     page records which happened in data-webgl, so a guard can read it rather than assume.
//   * it stops when the tab is hidden or the canvas is offscreen, so a background costs nothing
//     while somebody reads the rest of the page.
(function () {
  "use strict";
  var canvas = document.getElementById("heroField");
  if (!canvas) return;
  var gl = null;
  try {
    gl = canvas.getContext("webgl", {alpha: true, antialias: false, depth: false,
                                     powerPreference: "low-power"})
      || canvas.getContext("experimental-webgl", {alpha: true});
  } catch (error) {
    gl = null;
  }
  if (!gl) {
    canvas.setAttribute("data-webgl", "unavailable");
    canvas.style.display = "none";
    return;
  }

  var VERTEX = [
    "attribute vec2 a_pos;",
    "void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }"
  ].join("\n");
  var FRAGMENT = [
    "precision mediump float;",
    "uniform vec2 u_res;",
    "uniform float u_t;",
    "float hash(float n) { return fract(sin(n) * 43758.5453); }",
    "void main() {",
    "  vec2 p = gl_FragCoord.xy / u_res;",
    "  float y = p.y * 46.0 + u_t * 0.6;",
    "  float row = floor(y);",
    "  float line = smoothstep(0.10, 0.0, fract(y));",
    "  float start = hash(row + 7.0);",
    "  float len = 0.20 + 0.60 * hash(row);",
    "  float x = fract(p.x - start + 1.0);",
    "  float body = step(0.0, x) * step(x, len);",
    "  float accent = step(0.972, hash(row + 3.0));",
    "  vec3 ink = mix(vec3(0.10, 0.11, 0.12), vec3(0.85, 0.62, 0.05), accent);",
    "  float a = line * body * (0.07 + 0.18 * hash(row + 11.0)) * (1.0 + accent);",
    "  gl_FragColor = vec4(ink, a);",
    "}"
  ].join("\n");

  function compile(kind, source) {
    var shader = gl.createShader(kind);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      return null;
    }
    return shader;
  }

  var vertex = compile(gl.VERTEX_SHADER, VERTEX);
  var fragment = compile(gl.FRAGMENT_SHADER, FRAGMENT);
  if (!vertex || !fragment) {
    canvas.setAttribute("data-webgl", "unavailable");
    canvas.style.display = "none";
    return;
  }
  var program = gl.createProgram();
  gl.attachShader(program, vertex);
  gl.attachShader(program, fragment);
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    canvas.setAttribute("data-webgl", "unavailable");
    canvas.style.display = "none";
    return;
  }
  gl.useProgram(program);

  var buffer = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  var position = gl.getAttribLocation(program, "a_pos");
  gl.enableVertexAttribArray(position);
  gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
  var uRes = gl.getUniformLocation(program, "u_res");
  var uTime = gl.getUniformLocation(program, "u_t");

  var frames = 0;
  var visible = true;
  var running = false;
  var started = 0;

  function resize() {
    var ratio = Math.min(window.devicePixelRatio || 1, 2);
    var width = Math.max(1, Math.round(canvas.clientWidth * ratio));
    var height = Math.max(1, Math.round(canvas.clientHeight * ratio));
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width;
      canvas.height = height;
    }
    gl.viewport(0, 0, canvas.width, canvas.height);
  }

  function draw(seconds) {
    resize();
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.uniform2f(uRes, canvas.width, canvas.height);
    gl.uniform1f(uTime, seconds);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    frames += 1;
    canvas.setAttribute("data-webgl-frames", String(frames));
  }

  var reduce = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
  function still() {
    return !!(reduce && reduce.matches);
  }

  function loop(now) {
    if (!running) return;
    if (!started) started = now;
    draw((now - started) / 1000);
    if (still()) { running = false; return; }
    window.requestAnimationFrame(loop);
  }

  function start() {
    if (running) return;
    running = true;
    window.requestAnimationFrame(loop);
  }

  function stop() {
    running = false;
  }

  function sync() {
    if (document.hidden || !visible) { stop(); return; }
    start();
  }

  canvas.setAttribute("data-webgl", "live");
  draw(0);
  if (!still()) {
    if (window.IntersectionObserver) {
      var observer = new window.IntersectionObserver(function (entries) {
        visible = entries[0] ? entries[0].isIntersecting : true;
        sync();
      });
      observer.observe(canvas);
    }
    document.addEventListener("visibilitychange", sync);
    if (reduce && reduce.addEventListener) {
      reduce.addEventListener("change", function () { if (still()) { stop(); draw(0); } else { sync(); } });
    }
    sync();
  }
})();
