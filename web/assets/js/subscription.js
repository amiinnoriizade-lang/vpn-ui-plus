(function () {
  // Vue app for Subscription page
  const el = document.getElementById('subscription-data');
  if (!el) return;
  const textarea = document.getElementById('subscription-links');
  const rawLinks = (textarea?.value || '').split('\n').filter(Boolean);

  const data = {
    sId: el.getAttribute('data-sid') || '',
    subUrl: el.getAttribute('data-sub-url') || '',
    subJsonUrl: el.getAttribute('data-subjson-url') || '',
    subClashUrl: el.getAttribute('data-subclash-url') || '',
    download: el.getAttribute('data-download') || '',
    upload: el.getAttribute('data-upload') || '',
    used: el.getAttribute('data-used') || '',
    total: el.getAttribute('data-total') || '',
    remained: el.getAttribute('data-remained') || '',
    expireMs: (parseInt(el.getAttribute('data-expire') || '0', 10) || 0) * 1000,
    lastOnlineMs: (parseInt(el.getAttribute('data-lastonline') || '0', 10) || 0),
    downloadByte: parseInt(el.getAttribute('data-downloadbyte') || '0', 10) || 0,
    uploadByte: parseInt(el.getAttribute('data-uploadbyte') || '0', 10) || 0,
    totalByte: parseInt(el.getAttribute('data-totalbyte') || '0', 10) || 0,
    datepicker: el.getAttribute('data-datepicker') || 'gregorian',
    credentialCards: (() => {
      try {
        const encoded = el.getAttribute('data-credential-cards') || '';
        const decoded = decodeB64(encoded);
        const parsed = decoded ? JSON.parse(decoded) : [];
        return Array.isArray(parsed) ? parsed : [];
      } catch (e) { return []; }
    })(),
  };

  // Normalize lastOnline to milliseconds if it looks like seconds
  if (data.lastOnlineMs && data.lastOnlineMs < 10_000_000_000) {
    data.lastOnlineMs *= 1000;
  }

  function renderLink(item) {
    return (
      Vue.h('a-list-item', {}, [
        Vue.h('a-space', { props: { size: 'small' } }, [
          Vue.h('a-button', { props: { size: 'small' }, on: { click: () => copy(item) } }, [Vue.h('a-icon', { props: { type: 'copy' } })]),
          Vue.h('span', { class: 'break-all' }, item)
        ])
      ])
    );
  }

  function copy(text) {
    ClipboardManager.copyText(text).then(ok => {
      const messageType = ok ? 'success' : 'error';
      Vue.prototype.$message[messageType](ok ? 'Copied' : 'Copy failed');
    });
  }

  function open(url) {
    window.location.href = url;
  }

  function drawQR(value) {
    try {
      new QRious({ element: document.getElementById('qrcode'), value, size: 220 });
    } catch (e) {
      console.warn(e);
    }
  }

  // Decode URL-safe and standard base64 as UTF-8.
  function decodeB64(value) {
    try {
      let raw = value.replace(/-/g, '+').replace(/_/g, '/');
      while (raw.length % 4) raw += '=';
      const binary = atob(raw);
      const bytes = Uint8Array.from(binary, ch => ch.charCodeAt(0));
      return new TextDecoder().decode(bytes);
    } catch (e) { return ''; }
  }

  function safeDecode(value) {
    try { return decodeURIComponent(value || ''); } catch (e) { return value || ''; }
  }

  // Compact protocol wordmarks: recognizable abbreviations, not third-party trademarks.
  function protocolLogo(protocol) {

    const key = String(protocol || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    const marks = {
      vless: 'VL', vmess: 'VM', trojan: 'TR', shadowsocks: 'SS',
      hysteria: 'HY', hysteria2: 'H2', tuic: 'TU', anytls: 'AT',
      naiveproxy: 'NP', wireguard: 'WG', amneziawg: 'AWG',
      l2tp: 'L2', l2tpipsec: 'L2+', openvpn: 'OVPN',
      openconnect: 'OC', sstp: 'ST', ikev2: 'IKE', pptp: 'PT',
      ssh: 'SSH', mtproto: 'MT', connection: 'VPN'
    };
    return marks[key] || (String(protocol || 'VPN').replace(/[^a-z0-9]/gi, '').slice(0, 3).toUpperCase() || 'VPN');
  }

  // Every subscription entry becomes a readable protocol card.
  function protocolIcon(protocol) {
    const key = String(protocol || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    const icons = {
      vless:'api', vmess:'deployment-unit', trojan:'safety-certificate', shadowsocks:'lock',
      hysteria:'thunderbolt', hysteria2:'thunderbolt', tuic:'rocket', anytls:'security-scan',
      naiveproxy:'global', wireguard:'branches', amneziawg:'branches', l2tp:'key',
      l2tpipsec:'safety', openvpn:'cloud-download', openconnect:'link',
      sstp:'swap', ikev2:'safety', pptp:'lock', ssh:'code', mtproto:'send'
    };
    return icons[key] || 'api';
  }

 // Credentials and endpoint fields are extracted from the actual generated URI; absent values
  // are omitted rather than fabricated.
  function parseConnectionCard(link, idx) {
    const card = { key: link + ':' + idx, index: idx, qrId: 'connection-qr-' + idx, link, protocol: 'Connection', host: '', port: '', fields: [], credentialProfile: false, importable: true };
    const add = (label, value) => {
      if (value !== undefined && value !== null && String(value).trim() !== '') {
        card.fields.push({ label, value: String(value) });
      }
    };
    const addQuery = (params, key, label) => add(label, params.get(key));
    try {
      const scheme = (link.split('://')[0] || '').toLowerCase();
      card.scheme = scheme.toUpperCase();
      const hashAt = link.indexOf('#');
      const remark = hashAt >= 0 ? safeDecode(link.slice(hashAt + 1)) : '';
      const vpnMatch = remark.match(/(L2TP\/IPsec|OpenVPN|OpenConnect|SSTP|IKEv2|PPTP)\b/i);
      const vpnField = name => {
        const match = remark.match(new RegExp('(?:^|\\s)' + name + '=([^\\s]+)'));
        return match ? match[1] : '';
      };

      if (scheme === 'vmess') {
        const cfg = JSON.parse(decodeB64(link.slice(8).split('#')[0]));
        card.protocol = 'VMess';
        card.host = cfg.add || '';
        card.port = cfg.port || '';
        add('UUID', cfg.id); add('Alter ID', cfg.aid); add('Encryption', cfg.scy || 'auto');
        add('Transport', cfg.net || 'tcp'); add('TLS', cfg.tls || 'none');
        add('SNI / Host', cfg.sni || cfg.host); add('Path', cfg.path);
        add('Header type', cfg.type);
      } else if (scheme === 'ssh') {
        const raw = decodeB64(link.slice(6).split('#')[0]);
        const at = raw.lastIndexOf('@');
        const auth = at >= 0 ? raw.slice(0, at) : '';
        const endpoint = at >= 0 ? raw.slice(at + 1) : raw;
        const sep = auth.indexOf(':');
        const hostPort = endpoint.match(/^\[?([^\]]+)\]?(?::(\d+))?$/);
        card.protocol = 'SSH';
        if (hostPort) { card.host = hostPort[1]; card.port = hostPort[2] || ''; }
        add('Username', sep >= 0 ? auth.slice(0, sep) : auth);
        add('Password', sep >= 0 ? auth.slice(sep + 1) : '');
      } else if (scheme === 'tg') {
        const params = new URL('https://local/' + link.slice(link.indexOf('?') + 1)).searchParams;
        card.protocol = 'MTProto';
        card.host = params.get('server') || '';
        card.port = params.get('port') || '';
        add('Proxy secret', params.get('secret'));
      } else {
        const url = new URL(link);
        const params = url.searchParams;
        card.host = url.hostname || '';
        card.port = url.port || '';
        const user = safeDecode(url.username);
        const pass = safeDecode(url.password);
        const credentialVpn = ['l2tp', 'pptp', 'openvpn', 'openconnect', 'sstp', 'ikev2'].includes(scheme);
        const customVpn = (vpnMatch && scheme === 'trojan') || credentialVpn;

        if (customVpn) {
          const protocolNames = { l2tp: 'L2TP', pptp: 'PPTP', openvpn: 'OpenVPN', openconnect: 'OpenConnect', sstp: 'SSTP', ikev2: 'IKEv2' };
          card.protocol = (vpnMatch && vpnMatch[1]) || protocolNames[scheme] || 'VPN';
          card.credentialProfile = true;
          card.importable = false;
          card.scheme = 'VPN ACCOUNT';
          card.name = (remark || card.protocol).replace(/[-_\s]+(?:L2TP\/IPsec|OpenVPN|OpenConnect|SSTP|IKEv2|PPTP)\b.*$/i, '').trim() || card.protocol;
          add('Username', vpnField('user') || user || params.get('username'));
          add('Password', vpnField('pass') || pass || params.get('password'));
          add('IPsec', vpnField('ipsec'));
          add('IPsec PSK', vpnField('psk') || params.get('psk') || params.get('secret'));
          add('Authentication', params.get('auth'));
          add('Certificate', params.get('cert'));
        } else {
          const names = {
            vless: 'VLESS', trojan: 'Trojan', ss: 'Shadowsocks',
            hysteria: 'Hysteria', hysteria2: 'Hysteria2', hy2: 'Hysteria2',
            tuic: 'TUIC', anytls: 'AnyTLS', naive: 'NaiveProxy',
            wireguard: 'WireGuard'
          };
          card.protocol = names[scheme] || (scheme ? scheme.toUpperCase() : 'Connection');
          if (scheme === 'ss') {
            let auth = user;
            if (!auth && !url.hostname) auth = decodeB64(link.slice(5).split('#')[0]);
            const decodedAuth = auth.includes(':') ? auth : decodeB64(auth);
            if (decodedAuth.includes(':')) {
              const split = decodedAuth.indexOf(':');
              add('Method', decodedAuth.slice(0, split));
              add('Password', decodedAuth.slice(split + 1));
            } else add('Credentials', decodedAuth || auth);
          } else if (scheme === 'wireguard') {
            add('Private key', user);
            addQuery(params, 'publickey', 'Server public key');
            addQuery(params, 'presharedkey', 'Pre-shared key');
            addQuery(params, 'address', 'Client address');
            addQuery(params, 'mtu', 'MTU');
          } else {
            if (scheme === 'vless') add('UUID', user);
            else if (scheme === 'trojan') add('Password / Secret', user || pass);
            else add('Username / ID', user);
            if (scheme !== 'trojan') add('Password / Secret', pass);
          }
          addQuery(params, 'type', 'Transport');
          addQuery(params, 'security', 'Security');
          addQuery(params, 'encryption', 'Encryption');
          addQuery(params, 'flow', 'Flow');
          addQuery(params, 'sni', 'SNI');
          addQuery(params, 'fp', 'Fingerprint');
          addQuery(params, 'path', 'Path');
          addQuery(params, 'host', 'Host header');
          addQuery(params, 'serviceName', 'Service name');
          addQuery(params, 'obfs', 'Obfuscation');
          addQuery(params, 'obfs-password', 'Obfuscation password');
        }
      }
      add('Server address', card.host);
      add('Server port', card.port);
      if (remark && !vpnMatch && !card.credentialProfile) add('Profile / Account', remark);
      if (!card.name) card.name = remark || card.protocol;
      card.logo = protocolLogo(card.protocol);
      card.icon = protocolIcon(card.protocol);
      return card;
    } catch (e) {
      card.protocol = 'Connection profile';
      card.name = 'Connection ' + (idx + 1);
      add('Subscription link', link);
      return card;
    }
  }

  // Try to extract a human label (email/ps) from different link types
  function linkName(link, idx) {
    try {
      if (link.startsWith('vmess://')) {
        const json = JSON.parse(atob(link.replace('vmess://', '')));
        if (json.ps) return json.ps;
        if (json.add && json.id) return json.add; // fallback host
      } else if (link.startsWith('vless://') || link.startsWith('trojan://')) {
        const hashIdx = link.indexOf('#');
        if (hashIdx !== -1) return decodeURIComponent(link.substring(hashIdx + 1));
        const qIdx = link.indexOf('?');
        if (qIdx !== -1) {
          const qs = new URL('http://x/?' + link.substring(qIdx + 1, hashIdx !== -1 ? hashIdx : undefined)).searchParams;
          if (qs.get('remark')) return qs.get('remark');
          if (qs.get('email')) return qs.get('email');
        }
        const at = link.indexOf('@');
        const protSep = link.indexOf('://');
        if (at !== -1 && protSep !== -1) return link.substring(protSep + 3, at);
      } else if (link.startsWith('ss://')) {
        const hashIdx = link.indexOf('#');
        if (hashIdx !== -1) return decodeURIComponent(link.substring(hashIdx + 1));
      } else if (link.startsWith('tg://')) {
        // tg://proxy?server=HOST&port=..&secret=.. -> label with the server host.
        const qs = new URL('http://x/?' + link.substring(link.indexOf('?') + 1)).searchParams;
        const host = qs.get('server');
        return host ? 'MTProto (' + host + ')' : 'MTProto';
      } else if (link.startsWith('ssh://')) {
        // ssh://base64(user:pass@host:port)[#label] -> prefer the #label, else the host.
        const hashIdx = link.indexOf('#');
        if (hashIdx !== -1) return decodeURIComponent(link.substring(hashIdx + 1));
        const decoded = atob(link.substring('ssh://'.length));
        const at = decoded.lastIndexOf('@');
        return 'SSH' + (at !== -1 ? ' (' + decoded.substring(at + 1) + ')' : '');
      } else if (link.startsWith('wireguard://')) {
        // wg-c/awg: wireguard://<privkey>@host:port?..#remark -> the remark names the
        // device; fall back to the endpoint so a link without one still reads.
        const hashIdx = link.indexOf('#');
        if (hashIdx !== -1) return decodeURIComponent(link.substring(hashIdx + 1));
        const at = link.indexOf('@');
        const qIdx = link.indexOf('?');
        return at !== -1 ? 'WireGuard (' + link.substring(at + 1, qIdx === -1 ? undefined : qIdx) + ')'
                         : 'WireGuard';
      }
    } catch (e) { /* ignore and fallback */ }
    return 'Link ' + (idx + 1);
  }

  const app = new Vue({
    delimiters: ['[[', ']]'],
    el: '#app',
    data: {
      themeSwitcher,
      app: data,
      links: rawLinks,
      lang: '',
      viewportWidth: (typeof window !== 'undefined' ? window.innerWidth : 1024),
    },
    async mounted() {
      this.lang = LanguageManager.getLanguage();
      const tpl = document.getElementById('subscription-data');
      const sj = tpl ? tpl.getAttribute('data-subjson-url') : '';
      const sc = tpl ? tpl.getAttribute('data-subclash-url') : '';
      if (sj) this.app.subJsonUrl = sj;
      if (sc) this.app.subClashUrl = sc;
      drawQR(this.app.subUrl);
      try {
        const elJson = document.getElementById('qrcode-subjson');
        if (elJson && this.app.subJsonUrl) {
          new QRious({ element: elJson, value: this.app.subJsonUrl, size: 220 });
        }
        const elClash = document.getElementById('qrcode-subclash');
        if (elClash && this.app.subClashUrl) {
          new QRious({ element: elClash, value: this.app.subClashUrl, size: 220 });
        }
      } catch (e) { /* ignore */ }
      this._onResize = () => { this.viewportWidth = window.innerWidth; };
      window.addEventListener('resize', this._onResize);
    },
    beforeDestroy() {
      if (this._onResize) window.removeEventListener('resize', this._onResize);
    },
    computed: {
      connectionCards() {
        const structured = (this.app.credentialCards || []).map((card, idx) => ({
          ...card,
          key: card.key || ('credential-' + idx),
          index: idx,
          qrId: 'connection-qr-credential-' + idx,
          credentialProfile: true,
          importable: false,
          scheme: 'VPN ACCOUNT',
          logo: protocolLogo(card.protocol),
          icon: protocolIcon(card.protocol),
          fields: Array.isArray(card.fields) ? card.fields : [],
        }));
        const consumed = new Set(structured.map(card => card.link).filter(Boolean));
        const parsed = this.links
          .filter(link => !consumed.has(link))
          .map((link, idx) => parseConnectionCard(link, idx));
        return structured.concat(parsed);
      },
      isMobile() {
        return this.viewportWidth < 576;
      },
      isUnlimited() {
        return !this.app.totalByte;
      },
      isActive() {
        const now = Date.now();
        const expiryOk = !this.app.expireMs || this.app.expireMs >= now;
        const trafficOk = !this.app.totalByte || (this.app.uploadByte + this.app.downloadByte) <= this.app.totalByte;
        return expiryOk && trafficOk;
      },
      shadowrocketUrl() {
        const rawUrl = this.app.subUrl + '?flag=shadowrocket';
        const base64Url = btoa(rawUrl);
        const remark = encodeURIComponent(this.app.sId || 'Subscription');
        return `shadowrocket://add/sub/${base64Url}?remark=${remark}`;
      },
      v2boxUrl() {
        return `v2box://install-sub?url=${encodeURIComponent(this.app.subUrl)}&name=${encodeURIComponent(this.app.sId)}`;
      },
      streisandUrl() {
        return `streisand://import/${encodeURIComponent(this.app.subUrl)}`;
      },
      v2raytunUrl() {
        return this.app.subUrl;
      },
      npvtunUrl() {
        return this.app.subUrl;
      },
      happUrl() {
        return `happ://add/${this.app.subUrl}`;
      }
    },
    methods: {
      toggleConnectionQR(card) {
        if (!card.importable || !card.link) return;
        card.showQr = !card.showQr;
        if (!card.showQr) return;
        this.$nextTick(() => {
          const canvas = document.getElementById(card.qrId);
          if (!canvas || canvas.dataset.ready === '1') return;
          try {
            new QRious({ element: canvas, value: card.link, size: 164, level: 'M' });
            canvas.dataset.ready = '1';
          } catch (e) { canvas.hidden = true; }
        });
      },
      copyAccount(card) {
        const lines = [card.protocol + (card.name ? ' - ' + card.name : '')];
        (card.fields || []).forEach(field => lines.push(field.label + ': ' + field.value));
        copy(lines.join('\n'));
      },
      renderLink,
      copy,
      open,
      linkName,
      i18nLabel(key) {
        return '{{ i18n "' + key + '" }}';
      },
    },
  });
})();
