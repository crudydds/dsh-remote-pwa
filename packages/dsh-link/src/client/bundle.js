/**
 * dsh-link — client half (hand-written bundle, no build step).
 *
 * The Host half serves this file as `/plugins/dsh-link/client.js`; executing it only
 * registers a factory (`window.__ModuleLoader__.load`). Materialising the module
 * returns an ordinary Cordis client plugin whose `apply` mounts one entry in the
 * `settings.remoteConnection.extensions` list slot — the seat the shipped Remote
 * connection settings page renders after its own panel.
 *
 * Deliberately requires **only** `react` (a baseline module): importing
 * `@deepseek-ai/dsh-client-ui-*` from outside the DSH repository would pull a second
 * copy of the module graph. All copy is Chinese and lives in this file, so the card
 * has no locale-service dependency; `locale/*.json` mirrors it for packaging.
 *
 * Data path: `POST /api/dshLink/{status|bind|unbind|revokeAllDevices|probe}`, the
 * exact Fetch routes the Host half registers (§13.2). Same origin, same cookie.
 */
;(function () {
  'use strict'

  var loader = globalThis.__ModuleLoader__
  if (!loader || typeof loader.load !== 'function') return

  /** `react`, assigned when the factory materialises (a baseline module request). */
  var React

  /** Card copy: degradation reason → Chinese explanation. */
  var DEGRADATION_LABELS = {
    no_ipv6: '未找到可用的公网 IPv6 地址，保留原有监听配置',
    dns_error: 'AAAA 记录更新失败，手机可能无法解析该域名',
    acme_error: '证书签发或续期失败，将自动重试',
    ca_error: '本地根证书签发或读取失败，将自动重试',
    server_unreachable: '登记服务暂时不可达，已连接的手机不受影响',
    config_error: 'DSH 拒绝了本地监听配置写入（三行配置未生效）',
    revoked: '主机令牌已被服务端撤销，请重新绑定',
  }

  /** Card copy: plugin state → Chinese label. */
  var STATE_LABELS = {
    unbound: '未绑定',
    awaiting_approval: '等待手机确认',
    bound: '已绑定（等待签发证书）',
    issuing_cert: '正在签发证书',
    ready: '已就绪',
  }

  var REMOTE_LIMIT_NOTE =
    '方案 II 限制：本插件只改写 DSH 的监听地址与证书。同一 DSH 上的远程设备登录凭据由 Remote 连接插件签发，' +
    '撤销后需要设备重新登录；已通过 HTTPS 建立会话的手机不会因地址变更被断开。'

  function stateLabel(state) {
    return STATE_LABELS[state] || String(state || '未知')
  }

  function degradationText(list) {
    if (!Array.isArray(list) || list.length === 0) return '无'
    return list.map(function (reason) { return DEGRADATION_LABELS[reason] || String(reason) }).join('；')
  }

  function dayText(ms) {
    var days = Math.floor(ms / 86400000)
    if (days >= 1) return '剩余 ' + days + ' 天'
    return '不足 1 天'
  }

  /** `notAfter` → `2027-01-01 08:00 到期（剩余 386 天）`; unparseable dates read as unknown. */
  function certificateText(certificate, nowMs) {
    if (!certificate || typeof certificate.notAfter !== 'string') return '未签发'
    var expiry = Date.parse(certificate.notAfter)
    if (!isFinite(expiry)) return '未签发'
    var stamp = new Date(expiry).toISOString().replace('T', ' ').slice(0, 16)
    if (expiry - nowMs <= 0) return stamp + '（已过期）'
    return stamp + ' 到期（' + dayText(expiry - nowMs) + '）'
  }

  /** Public address the phone connects to, from the applied listener. */
  function addressText(snapshot) {
    if (!snapshot) return '—'
    if (typeof snapshot.publicUrl === 'string' && snapshot.publicUrl !== '') return snapshot.publicUrl
    if (typeof snapshot.address === 'string' && snapshot.address !== '') {
      var host = snapshot.address.indexOf(':') >= 0 ? '[' + snapshot.address + ']' : snapshot.address
      return 'https://' + host + ':' + String(snapshot.port || '')
    }
    return '—'
  }

  /**
   * The CA fingerprint the phone has to trust (§15.4).
   *
   * The host reports the short SHA-256 prefix; the card shows it verbatim so the
   * user can match it against the certificate the phone asks to install.
   */
  function caFingerprintText(snapshot) {
    if (!snapshot) return '未签发'
    if (typeof snapshot.caFingerprint === 'string' && snapshot.caFingerprint !== '') {
      return snapshot.caFingerprint
    }
    return '未签发'
  }

  /**
   * The instructions for installing the root certificate (§15.4).
   *
   * `null` when there is nothing to install yet (ACME mode, or unbound host).
   * The download URL is served by the registration service over its own true
   * certificate, so it works before the phone trusts the CA.
   */
  function caInstallHint(snapshot) {
    if (!snapshot) return null
    var url = snapshot.caDownloadUrl
    if (typeof url !== 'string' || url === '') return null
    return {
      url: url,
      ios: 'iOS：先在「设置 → 通用 → 关于本机 → 证书信任设置」中为本机 CA 开启完全信任，否则 HTTPS 会失败。',
      android: 'Android：安装时把用途选择为「VPN 和应用」，其他用途不会用于 HTTPS 校验。',
    }
  }

  /** The six status lines the card renders (pure, so `test/client` can assert it). */
  function summaryRows(snapshot, nowMs) {
    if (!snapshot) return []
    return [
      { label: '绑定状态', value: stateLabel(snapshot.state) },
      { label: '子域名', value: snapshot.host && snapshot.host.fqdn ? snapshot.host.fqdn : '未分配' },
      // §15.4: the phone connects straight to the IPv6 literal, so the bracketed
      // `https://[<ipv6>]:<port>/` form is the address the user has to type.
      { label: '访问地址', value: addressText(snapshot) },
      { label: '证书', value: certificateText(snapshot.certificate, nowMs) },
      { label: 'CA 指纹', value: caFingerprintText(snapshot) },
      { label: '降级原因', value: degradationText(snapshot.degradation) },
    ]
  }

  /**
   * The "install the root certificate" block (§15.4).
   *
   * Everything is built through `React.createElement` — no HTML string, no inline
   * handler, no inline `style` attribute. The Host serves this bundle under
   * `script-src 'self'` with no `unsafe-inline`, so an inline script or `onclick=`
   * would be refused by the browser (and the card would silently lose the link).
   *
   * `download` is a hint only: the endpoint answers `text/plain` either way, and a
   * plain navigation carries the same-origin session cookie the endpoint requires.
   */
  function RootCertificateBlock(props) {
    return React.createElement('div', { style: S.install }, [
      React.createElement('div', { key: 'title', style: S.installTitle }, '安装根证书'),
      React.createElement(
        'div',
        { key: 'lead' },
        '手机需安装一次本机根证书，否则 https://[' +
          String(props.ipv6 || '') +
          '] 会提示证书不受信任。',
      ),
      React.createElement('div', { key: 'ios', style: S.note }, props.ios),
      React.createElement('div', { key: 'android', style: S.note }, props.android),
      React.createElement(
        'a',
        {
          key: 'download',
          href: props.url,
          download: 'ca.pem',
          rel: 'noopener noreferrer',
          style: S.link,
        },
        '下载根证书 ca.pem',
      ),
      React.createElement('div', { key: 'url', style: S.note }, '下载地址：' + props.url),
    ])
  }

  /**
   * The alternate launch link the Host reports, §16.3.
   *
   * `<PUBLIC_URL>/app/#bootstrap=<hostId>.<token>` — the token travels in the
   * **fragment**, so it never reaches the registration service or its logs. The
   * Host returns `null` until DSH has produced a launch token (the card then shows
   * a waiting hint instead of an empty block).
   */
  function bootstrapUrl(snapshot) {
    if (!snapshot) return null
    var url = snapshot.bootstrapUrl
    if (typeof url !== 'string' || url === '') return null
    // Defence in depth: only a fragment-carried token is ever rendered.
    return url.indexOf('#bootstrap=') > 0 ? url : null
  }

  /**
   * Minimal ISO/IEC 18004 QR Code encoder (Byte mode, ECC level M, Versions 1–10).
   *
   * Zero external dependencies so the hand-written client bundle stays self-contained
   * and CSP-safe (pure SVG via `React.createElement`, no inline script/handler).
   * Capacity at level M goes up to 213 UTF-8 bytes — comfortably covering both
   * host-bind URLs (~60 B) and `#bootstrap=<hostId>.<token>` URLs (~130 B).
   */
  var QR_VERSIONS_M = [
    null,
    { cap: 14, ec: 10, g1: [1, 16], g2: [0, 0], align: [] },
    { cap: 26, ec: 16, g1: [1, 28], g2: [0, 0], align: [6, 18] },
    { cap: 42, ec: 26, g1: [1, 44], g2: [0, 0], align: [6, 22] },
    { cap: 62, ec: 18, g1: [2, 32], g2: [0, 0], align: [6, 26] },
    { cap: 84, ec: 24, g1: [2, 43], g2: [0, 0], align: [6, 30] },
    { cap: 106, ec: 16, g1: [4, 27], g2: [0, 0], align: [6, 34] },
    { cap: 122, ec: 18, g1: [4, 31], g2: [0, 0], align: [6, 22, 38] },
    { cap: 152, ec: 22, g1: [2, 38], g2: [2, 39], align: [6, 24, 42] },
    { cap: 180, ec: 22, g1: [3, 36], g2: [2, 37], align: [6, 26, 46] },
    { cap: 213, ec: 26, g1: [4, 43], g2: [1, 44], align: [6, 28, 50] },
  ]

  function qrGfMul(a, b) {
    var r = 0
    for (var i = 7; i >= 0; i--) {
      r = (r << 1) ^ ((r >>> 7) * 0x11d)
      if (((b >>> i) & 1) !== 0) r ^= a
    }
    return r
  }

  function qrRsDivisor(degree) {
    var result = new Array(degree).fill(0)
    result[degree - 1] = 1
    var root = 1
    for (var i = 0; i < degree; i++) {
      for (var j = 0; j < degree; j++) {
        result[j] = qrGfMul(result[j], root)
        if (j + 1 < degree) result[j] ^= result[j + 1]
      }
      root = qrGfMul(root, 2)
    }
    return result
  }

  function qrRsRemainder(data, divisor) {
    var result = new Array(divisor.length).fill(0)
    for (var i = 0; i < data.length; i++) {
      var factor = data[i] ^ result.shift()
      result.push(0)
      for (var j = 0; j < divisor.length; j++) {
        result[j] ^= qrGfMul(divisor[j], factor)
      }
    }
    return result
  }

  function qrUtf8Bytes(text) {
    if (typeof globalThis.TextEncoder === 'function') {
      return Array.from(new globalThis.TextEncoder().encode(text))
    }
    var out = []
    var encoded = encodeURIComponent(text)
    for (var i = 0; i < encoded.length; i++) {
      if (encoded.charAt(i) === '%') {
        out.push(parseInt(encoded.slice(i + 1, i + 3), 16))
        i += 2
      } else {
        out.push(encoded.charCodeAt(i))
      }
    }
    return out
  }

  function qrPenalty(modules, size) {
    var penalty = 0
    var x, y, run, color
    for (y = 0; y < size; y++) {
      run = 1
      color = modules[y][0]
      for (x = 1; x < size; x++) {
        if (modules[y][x] === color) {
          run++
          if (run === 5) penalty += 3
          else if (run > 5) penalty += 1
        } else {
          color = modules[y][x]
          run = 1
        }
      }
    }
    for (x = 0; x < size; x++) {
      run = 1
      color = modules[0][x]
      for (y = 1; y < size; y++) {
        if (modules[y][x] === color) {
          run++
          if (run === 5) penalty += 3
          else if (run > 5) penalty += 1
        } else {
          color = modules[y][x]
          run = 1
        }
      }
    }
    for (y = 0; y < size - 1; y++) {
      for (x = 0; x < size - 1; x++) {
        var c = modules[y][x]
        if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1]) {
          penalty += 3
        }
      }
    }
    var dark = 0
    for (y = 0; y < size; y++) {
      for (x = 0; x < size; x++) {
        if (modules[y][x]) dark++
      }
    }
    var k = Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size))
    penalty += k * 10
    return penalty
  }

  /** Encode UTF-8 text into a boolean QR matrix (level M); returns null if unsupported. */
  function encodeQrMatrix(text) {
    if (typeof text !== 'string' || text.length === 0) return null
    var bytes = qrUtf8Bytes(text)
    var ver = 0
    for (var v = 1; v < QR_VERSIONS_M.length; v++) {
      if (bytes.length <= QR_VERSIONS_M[v].cap) {
        ver = v
        break
      }
    }
    if (ver === 0) return null

    var spec = QR_VERSIONS_M[ver]
    var totalDataCw = spec.g1[0] * spec.g1[1] + spec.g2[0] * spec.g2[1]
    var bits = []
    function pushBits(val, len) {
      for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1)
    }
    // Byte mode indicator (0100) + character count (8 bits for V1-9, 16 bits for V10)
    pushBits(0x4, 4)
    pushBits(bytes.length, ver <= 9 ? 8 : 16)
    for (var bi = 0; bi < bytes.length; bi++) pushBits(bytes[bi], 8)
    var capBits = totalDataCw * 8
    pushBits(0, Math.min(4, capBits - bits.length))
    while (bits.length % 8 !== 0) bits.push(0)
    var padByte = 0xec
    while (bits.length < capBits) {
      pushBits(padByte, 8)
      padByte = padByte === 0xec ? 0x11 : 0xec
    }
    var dataCw = []
    for (var ci = 0; ci < bits.length; ci += 8) {
      var b = 0
      for (var k = 0; k < 8; k++) b = (b << 1) | bits[ci + k]
      dataCw.push(b)
    }

    // Split into blocks, compute Reed-Solomon ECC, and interleave
    var blocks = []
    var ecBlocks = []
    var divisor = qrRsDivisor(spec.ec)
    var offset = 0
    var groupDefs = [spec.g1, spec.g2]
    for (var gi = 0; gi < groupDefs.length; gi++) {
      var count = groupDefs[gi][0]
      var len = groupDefs[gi][1]
      for (var bIdx = 0; bIdx < count; bIdx++) {
        var slice = dataCw.slice(offset, offset + len)
        offset += len
        blocks.push(slice)
        ecBlocks.push(qrRsRemainder(slice, divisor))
      }
    }
    var maxDataLen = Math.max(spec.g1[1], spec.g2[1])
    var codewords = []
    for (var di = 0; di < maxDataLen; di++) {
      for (var k1 = 0; k1 < blocks.length; k1++) {
        if (di < blocks[k1].length) codewords.push(blocks[k1][di])
      }
    }
    for (var ei = 0; ei < spec.ec; ei++) {
      for (var k2 = 0; k2 < ecBlocks.length; k2++) {
        codewords.push(ecBlocks[k2][ei])
      }
    }

    var size = ver * 4 + 17
    var modules = []
    var isFn = []
    for (var ry = 0; ry < size; ry++) {
      modules.push(new Array(size).fill(false))
      isFn.push(new Array(size).fill(false))
    }
    function setFn(x, y, dark) {
      modules[y][x] = dark
      isFn[y][x] = true
    }
    function drawFinder(cx, cy) {
      for (var dy = -4; dy <= 4; dy++) {
        for (var dx = -4; dx <= 4; dx++) {
          var xx = cx + dx
          var yy = cy + dy
          if (xx >= 0 && xx < size && yy >= 0 && yy < size) {
            var dist = Math.max(Math.abs(dx), Math.abs(dy))
            setFn(xx, yy, dist !== 2 && dist !== 4)
          }
        }
      }
    }
    function drawAlign(cx, cy) {
      for (var dy = -2; dy <= 2; dy++) {
        for (var dx = -2; dx <= 2; dx++) {
          setFn(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1)
        }
      }
    }
    function drawFormat(mask) {
      // ECC level M format bits = 00
      var data = (0 << 3) | mask
      var rem = data
      for (var i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537)
      var fbits = ((data << 10) | rem) ^ 0x5412
      for (var i1 = 0; i1 <= 5; i1++) setFn(8, i1, ((fbits >>> i1) & 1) !== 0)
      setFn(8, 7, ((fbits >>> 6) & 1) !== 0)
      setFn(8, 8, ((fbits >>> 7) & 1) !== 0)
      setFn(7, 8, ((fbits >>> 8) & 1) !== 0)
      for (var i2 = 9; i2 < 15; i2++) setFn(14 - i2, 8, ((fbits >>> i2) & 1) !== 0)
      for (var i3 = 0; i3 < 8; i3++) setFn(size - 1 - i3, 8, ((fbits >>> i3) & 1) !== 0)
      for (var i4 = 8; i4 < 15; i4++) setFn(8, size - 15 + i4, ((fbits >>> i4) & 1) !== 0)
      setFn(8, size - 8, true)
    }
    function drawVersion() {
      if (ver < 7) return
      var rem = ver
      for (var i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25)
      var vbits = (ver << 12) | rem
      for (var j = 0; j < 18; j++) {
        var dark = ((vbits >>> j) & 1) !== 0
        var a = size - 11 + (j % 3)
        var b = Math.floor(j / 3)
        setFn(a, b, dark)
        setFn(b, a, dark)
      }
    }

    for (var ti = 0; ti < size; ti++) {
      setFn(6, ti, ti % 2 === 0)
      setFn(ti, 6, ti % 2 === 0)
    }
    drawFinder(3, 3)
    drawFinder(size - 4, 3)
    drawFinder(3, size - 4)
    for (var ai = 0; ai < spec.align.length; ai++) {
      for (var aj = 0; aj < spec.align.length; aj++) {
        var firstI = ai === 0
        var lastI = ai === spec.align.length - 1
        var firstJ = aj === 0
        var lastJ = aj === spec.align.length - 1
        if ((firstI && firstJ) || (firstI && lastJ) || (lastI && firstJ)) continue
        drawAlign(spec.align[ai], spec.align[aj])
      }
    }
    drawFormat(0)
    drawVersion()

    // Place data + ECC bits in zigzag columns
    var bitIdx = 0
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5
      for (var vert = 0; vert < size; vert++) {
        for (var jCol = 0; jCol < 2; jCol++) {
          var cx = right - jCol
          var upward = ((right + 1) & 2) === 0
          var cy = upward ? size - 1 - vert : vert
          if (!isFn[cy][cx] && bitIdx < codewords.length * 8) {
            modules[cy][cx] = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) !== 0
            bitIdx++
          }
        }
      }
    }

    function applyMask(mask) {
      for (var y = 0; y < size; y++) {
        for (var x = 0; x < size; x++) {
          if (isFn[y][x]) continue
          var inv = false
          if (mask === 0) inv = (x + y) % 2 === 0
          else if (mask === 1) inv = y % 2 === 0
          else if (mask === 2) inv = x % 3 === 0
          else if (mask === 3) inv = (x + y) % 3 === 0
          else if (mask === 4) inv = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0
          else if (mask === 5) inv = ((x * y) % 2) + ((x * y) % 3) === 0
          else if (mask === 6) inv = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0
          else inv = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0
          if (inv) modules[y][x] = !modules[y][x]
        }
      }
    }

    var bestMask = 0
    var bestPenalty = Infinity
    for (var m = 0; m < 8; m++) {
      applyMask(m)
      drawFormat(m)
      var p = qrPenalty(modules, size)
      if (p < bestPenalty) {
        bestPenalty = p
        bestMask = m
      }
      applyMask(m)
    }
    applyMask(bestMask)
    drawFormat(bestMask)
    return modules
  }

  /** Render a QR code as a crisp CSP-safe SVG with a 4-module white quiet zone. */
  function QrCodeSvg(props) {
    var matrix = encodeQrMatrix(props.value)
    if (!matrix) return null
    var n = matrix.length
    var margin = 4
    var total = n + margin * 2
    var size = typeof props.size === 'number' ? props.size : 196
    var parts = []
    for (var y = 0; y < n; y++) {
      for (var x = 0; x < n; x++) {
        if (matrix[y][x]) {
          parts.push('M' + String(x + margin) + ',' + String(y + margin) + 'h1v1h-1z')
        }
      }
    }
    return React.createElement(
      'div',
      { style: S.qrWrap },
      React.createElement(
        'svg',
        {
          xmlns: 'http://www.w3.org/2000/svg',
          width: size,
          height: size,
          viewBox: '0 0 ' + String(total) + ' ' + String(total),
          role: 'img',
          'aria-label': props.label || '二维码',
          shapeRendering: 'crispEdges',
          style: S.qrSvg,
        },
        [
          React.createElement('rect', { key: 'bg', width: total, height: total, fill: '#ffffff' }),
          React.createElement('path', { key: 'fg', d: parts.join(''), fill: '#111111' }),
        ],
      ),
    )
  }

  /**
   * Ensure host-code confirmation URLs land on the web app (`/app/bind?...`).
   *
   * Older server builds returned `https://<host>/bind?code=…`, whereas the mobile
   * SPA is mounted under `/app/`; normalising here guarantees QR scans open the
   * confirmation page even before the server redirect is deployed.
   */
  function normalizeBindUri(raw) {
    if (typeof raw !== 'string' || raw === '') return ''
    try {
      var parsed = new URL(raw)
      if (parsed.pathname === '/bind' || parsed.pathname === '/bind/') {
        parsed.pathname = '/app/bind'
        return parsed.toString()
      }
      return raw
    } catch {
      return raw.replace(/^(https?:\/\/[^/]+)\/bind(\?|$)/, '$1/app/bind$2')
    }
  }

  /** Copy through the async clipboard; resolves to true when the copy was accepted. */
  function copyText(text) {
    var clipboard = globalThis.navigator && globalThis.navigator.clipboard
    if (!clipboard || typeof clipboard.writeText !== 'function') return Promise.resolve(false)
    return clipboard.writeText(text).then(
      function () { return true },
      function () { return false },
    )
  }

  /**
   * The "alternate launch link" block (§16.3).
   *
   * Renders a scannable QR code plus a text link and a copy button — zero external
   * dependencies. Everything is built through `React.createElement`; the copy button
   * carries a React `onClick` prop, **not** an inline `onclick` attribute, which
   * `script-src 'self'` would refuse.
   */
  function BootstrapBlock(props) {
    var copyState = React.useState('idle')
    var copyStateText = copyState[0]
    var setCopyState = copyState[1]

    var children = [
      React.createElement('div', { key: 'title', style: S.installTitle }, '备用启动链接'),
      React.createElement(
        'div',
        { key: 'lead', style: S.note },
        '手机扫描下方二维码或打开链接后，本机地址变化或 DSH 进程重启都能直接换新会话，无需再次在主机上确认。',
      ),
    ]

    if (props.url === null) {
      children.push(
        React.createElement('div', { key: 'waiting', style: S.note }, '等待 DSH 启动链接…'),
      )
      return React.createElement('div', { style: S.install }, children)
    }

    children.push(
      React.createElement(QrCodeSvg, { key: 'qr', value: props.url, size: 196, label: '备用启动链接二维码' }),
    )
    children.push(
      React.createElement(
        'a',
        { key: 'link', href: props.url, rel: 'noopener noreferrer', style: S.link },
        props.url,
      ),
    )
    children.push(
      React.createElement(
        'button',
        {
          key: 'copy',
          style: S.button,
          onClick: function () {
            copyText(props.url).then(function (ok) {
              setCopyState(ok ? 'copied' : 'failed')
            })
          },
        },
        copyStateText === 'copied' ? '已复制' : copyStateText === 'failed' ? '复制失败，请手动复制' : '复制链接',
      ),
    )
    children.push(
      React.createElement(
        'div',
        { key: 'hint', style: S.note },
        '令牌只保存在本机内存；链接里的 #bootstrap= 片段不会发送到登记服务。',
      ),
    )
    return React.createElement('div', { style: S.install }, children)
  }

  /** A host code remains actionable only until the service reports it expired. */
  function hostCodeActive(hostCode, nowMs) {
    if (!hostCode || typeof hostCode.hostCode !== 'string') return false
    var expiry = Date.parse(hostCode.expiresAt)
    return !isFinite(expiry) || expiry > nowMs
  }

  function errorMessage(error) {
    if (error && typeof error.message === 'string') return error.message
    return String(error)
  }

  /**
   * The Host answers a fixed, code-keyed message (§13.2) so that no underlying
   * exception text — which may quote a token or a path — reaches the browser.
   * Translate the codes here; `failure.message` is the fallback for a code this
   * bundle does not know yet.
   */
  var MESSAGES = {
    forbidden: '请求未通过本机 owner / 同源校验',
    invalid_body: '请求体不是合法 JSON 对象',
    confirm_required: '缺少确认参数 { confirm: true }',
    not_bound: '主机尚未绑定',
    internal: '主机执行失败，详见 DSH 日志',
  }

  /** Destructive actions carry a server-enforced second confirmation (§13.2). */
  var CONFIRM_PAYLOADS = { revokeAllDevices: { confirm: true } }

  /** One Remote call; `data` on success, a rejected Error otherwise. */
  async function request(action, payload) {
    var response = await globalThis.fetch('/api/dshLink/' + action, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload || {}),
    })
    var body = null
    try {
      body = await response.json()
    } catch {
      body = null
    }
    if (!response.ok || !body || body.ok === false) {
      var failure = body && body.error ? body.error : {}
      var text = (failure.code && MESSAGES[failure.code]) || failure.message || 'HTTP ' + String(response.status)
      if (response.status === 403) text = '仅本机 owner 会话可以操作（' + text + '）'
      var error = new Error(text)
      error.code = failure.code || 'http_' + String(response.status)
      throw error
    }
    return body.data
  }

  var S = {
    card: {
      border: '1px solid var(--dsh-border, #d6d6d6)',
      borderRadius: '8px',
      padding: '12px 14px',
      marginTop: '12px',
      display: 'flex',
      flexDirection: 'column',
      gap: '8px',
      fontSize: '13px',
      lineHeight: '1.5',
    },
    title: { margin: 0, fontSize: '14px', fontWeight: 600 },
    row: { display: 'flex', gap: '10px' },
    label: { flex: '0 0 84px', opacity: 0.7 },
    value: { flex: '1 1 auto', wordBreak: 'break-all' },
    code: {
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize: '20px',
      letterSpacing: '3px',
      fontWeight: 700,
    },
    actions: { display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '4px' },
    button: { padding: '4px 12px', borderRadius: '6px', cursor: 'pointer' },
    danger: { padding: '4px 12px', borderRadius: '6px', cursor: 'pointer', color: '#b42318' },
    note: { opacity: 0.7, fontSize: '12px' },
    error: { color: '#b42318', fontSize: '12px' },
    install: {
      border: '1px dashed var(--dsh-border, #d6d6d6)',
      borderRadius: '6px',
      padding: '8px 10px',
      display: 'flex',
      flexDirection: 'column',
      gap: '4px',
    },
    installTitle: { fontWeight: 600 },
    link: { fontSize: '13px', wordBreak: 'break-all' },
    qrWrap: {
      display: 'inline-flex',
      padding: '6px',
      background: '#ffffff',
      borderRadius: '8px',
      border: '1px solid var(--dsh-border, #d6d6d6)',
      alignSelf: 'flex-start',
      margin: '4px 0',
    },
    qrSvg: { display: 'block' },
    pending: {
      border: '1px dashed var(--dsh-border, #d6d6d6)',
      borderRadius: '6px',
      padding: '8px 10px',
      display: 'flex',
      flexDirection: 'column',
      gap: '4px',
    },
  }

  function Field(props) {
    return React.createElement(
      'div',
      { style: S.row },
      React.createElement('span', { style: S.label }, props.label),
      React.createElement('span', { style: S.value }, props.value),
    )
  }

  function DshLinkCard() {
    var state = React.useState({ loading: true, error: null, snapshot: null })
    var view = state[0]
    var setView = state[1]
    var confirmState = React.useState(null)
    var pending = confirmState[0]
    var setPending = confirmState[1]
    var busyState = React.useState(false)
    var busy = busyState[0]
    var setBusy = busyState[1]

    React.useEffect(function () {
      var stopped = false
      function load() {
        request('status').then(
          function (snapshot) {
            if (!stopped) setView({ loading: false, error: null, snapshot: snapshot })
          },
          function (error) {
            if (!stopped) setView({ loading: false, error: errorMessage(error), snapshot: null })
          },
        )
      }
      load()
      var timer = globalThis.setInterval(load, 2000)
      return function () {
        stopped = true
        globalThis.clearInterval(timer)
      }
    }, [])

    function run(action) {
      setBusy(true)
      setPending(null)
      request(action, CONFIRM_PAYLOADS[action])
        .then(
          function (snapshot) {
            if (snapshot && snapshot.state) setView({ loading: false, error: null, snapshot: snapshot })
          },
          function (error) {
            setView({ loading: false, error: errorMessage(error), snapshot: view.snapshot })
          },
        )
        .then(function () {
          setBusy(false)
        })
    }

    var snapshot = view.snapshot
    var now = Date.now()
    var hostCode = snapshot && snapshot.hostCode ? snapshot.hostCode : null
    var bound = !!(snapshot && snapshot.bound)

    var children = [
      React.createElement('h3', { key: 'title', style: S.title }, '远程访问（IPv6 直连 + 受信证书）'),
      view.loading
        ? React.createElement('div', { key: 'loading', style: S.note }, '正在读取状态…')
        : null,
      view.error ? React.createElement('div', { key: 'error', style: S.error }, view.error) : null,
    ]

    if (snapshot) {
      summaryRows(snapshot, now).forEach(function (row) {
        children.push(React.createElement(Field, { key: row.label, label: row.label, value: row.value }))
      })
      if (snapshot.lastError) {
        children.push(React.createElement(Field, { key: 'lastError', label: '最近错误', value: snapshot.lastError }))
      }
      if (Array.isArray(snapshot.bindings) && snapshot.bindings.length > 0) {
        children.push(
          React.createElement(Field, {
            key: 'bindings',
            label: '已绑定手机',
            value: snapshot.bindings
              .map(function (binding) { return binding.deviceName || binding.platform || binding.bindingId })
              .join('、'),
          }),
        )
      }
      // §15.4: the phone installs the local CA once; the block is only rendered when
      // the Host reports a download URL (i.e. bound, `certMode=local-ca`).
      var caInstall = caInstallHint(snapshot)
      if (caInstall !== null) {
        children.push(
          React.createElement(RootCertificateBlock, {
            key: 'caInstall',
            url: caInstall.url,
            ios: caInstall.ios,
            android: caInstall.android,
            ipv6: snapshot.address,
          }),
        )
      }
      // §16.3: the alternate launch link (fragment-only token). Always rendered so a
      // host that has no token yet shows the waiting hint instead of a blank block.
      children.push(
        React.createElement(BootstrapBlock, { key: 'bootstrap', url: bootstrapUrl(snapshot) }),
      )
    }

    if (hostCodeActive(hostCode, now)) {
      var bindUrl = normalizeBindUri(hostCode.qrPayload || hostCode.verificationUri)
      children.push(
        React.createElement(
          'div',
          { key: 'hostCode', style: S.pending },
          React.createElement('div', null, '用手机扫描下方二维码，或在手机浏览器打开地址确认绑定：'),
          React.createElement(QrCodeSvg, { key: 'qr', value: bindUrl, size: 196, label: '主机绑定二维码' }),
          React.createElement('div', { style: S.code }, hostCode.hostCode),
          React.createElement(
            'div',
            null,
            '确认地址：',
            React.createElement(
              'a',
              { href: bindUrl, target: '_blank', rel: 'noopener noreferrer', style: S.link },
              bindUrl,
            ),
          ),
          React.createElement('div', { style: S.note }, '有效期至 ' + hostCode.expiresAt),
        ),
      )
    }

    var actions = []
    if (!bound) {
      actions.push(
        React.createElement(
          'button',
          { key: 'bind', style: S.button, disabled: busy, onClick: function () { run('bind') } },
          '绑定手机',
        ),
      )
    } else {
      actions.push(
        React.createElement(
          'button',
          {
            key: 'unbind',
            style: S.button,
            disabled: busy || pending !== null,
            onClick: function () { setPending('unbind') },
          },
          '解绑',
        ),
      )
      actions.push(
        React.createElement(
          'button',
          {
            key: 'revoke',
            style: S.danger,
            disabled: busy || pending !== null,
            onClick: function () { setPending('revokeAllDevices') },
          },
          '撤销全部设备登录',
        ),
      )
    }
    if (pending !== null) {
      actions.push(
        React.createElement('span', { key: 'confirm', style: S.note }, '确认执行？'),
        React.createElement(
          'button',
          { key: 'yes', style: S.danger, disabled: busy, onClick: function () { run(pending) } },
          '确认',
        ),
        React.createElement(
          'button',
          { key: 'no', style: S.button, disabled: busy, onClick: function () { setPending(null) } },
          '取消',
        ),
      )
    }
    children.push(React.createElement('div', { key: 'actions', style: S.actions }, actions))
    children.push(
      React.createElement('div', { key: 'probe', style: S.note }, '状态每 2 秒刷新；换绑监听会断开设在旧地址上的连接。'),
    )
    children.push(React.createElement('div', { key: 'limit', style: S.note }, REMOTE_LIMIT_NOTE))

    return React.createElement('section', { style: S.card }, children)
  }

  function apply(ctx) {
    if (!ctx || ctx.slots === undefined) return
    ctx.effect(
      function () {
        return ctx.slots.inject('settings.remoteConnection.extensions', function () {
          return ctx.slots.register(
            { name: 'settings.remoteConnection.extensions', id: 'dsh-link' },
            DshLinkCard,
          )
        })
      },
      'dsh-link: settings card',
    )
  }

  // `React` is the only external request; the module loader answers baseline ids.
  loader.load({
    id: 'dsh-link',
    factory: function (require) {
      React = require('react')
      return {
        name: 'dsh-link',
        inject: ['slots'],
        apply: apply,
        // Pure helpers for `test/client/card.test.ts`; Cordis ignores extra exports.
        __test: {
          stateLabel: stateLabel,
          degradationText: degradationText,
          certificateText: certificateText,
          addressText: addressText,
          caFingerprintText: caFingerprintText,
          caInstallHint: caInstallHint,
          RootCertificateBlock: RootCertificateBlock,
          bootstrapUrl: bootstrapUrl,
          copyText: copyText,
          BootstrapBlock: BootstrapBlock,
          summaryRows: summaryRows,
          hostCodeActive: hostCodeActive,
          MESSAGES: MESSAGES,
          CONFIRM_PAYLOADS: CONFIRM_PAYLOADS,
          DshLinkCard: DshLinkCard,
          encodeQrMatrix: encodeQrMatrix,
          QrCodeSvg: QrCodeSvg,
          normalizeBindUri: normalizeBindUri,
        },
      }
    },
  })
})()
