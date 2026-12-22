// 용어 도우미: 화면의 인증서·보안 전문 용어 옆에 작은 "?" 를 달고,
// 마우스를 올리거나(포커스·탭) 누르면 어린이도 알아들을 수 있는 설명을 보여 준다.
// - 같은 카드(구역) 안에서는 용어마다 처음 한 번만 표시해 화면이 지저분해지지 않게 한다.
// - 화면이 다시 그려져도(MutationObserver) 자동으로 다시 단다. 설명은 textContent 로만 넣는다(XSS 없음).
(() => {
  'use strict';
  // [키, 찾을 낱말(정규식 원문), 제목, 한 줄 뜻, 쉬운 설명]
  const TERMS = [
    ['cert', '인증서', '인증서', '웹사이트의 신분증', '인증서는 웹사이트의 "신분증"이에요. 브라우저가 "너 진짜 hnu.kr 맞아?" 하고 물으면, 사이트가 이 신분증을 보여 줘요. 믿을 수 있는 기관이 도장을 찍어 준 것이라 가짜 사이트는 흉내 낼 수 없어요.'],
    ['key', '개인키', '개인키', '인증서와 짝을 이루는 비밀 열쇠', '개인키는 집 열쇠 같은 거예요. 인증서(신분증)는 누구에게나 보여 줘도 되지만, 개인키는 서버만 몰래 가지고 있어야 해요. 이 열쇠를 잃어버리거나 남이 가져가면 가짜 사이트가 진짜인 척할 수 있으니 꼭꼭 숨겨야 해요.'],
    ['expire', '만료', '만료', '인증서 사용 기한이 끝남', '우유에 유통기한이 있듯이 인증서에도 쓸 수 있는 날짜가 정해져 있어요. 그날이 지나면 "만료"되어 브라우저가 "이 사이트는 위험해요!" 하고 빨간 경고를 띄워요. 그래서 만료되기 전에 새것으로 바꿔야 해요.'],
    ['renew', '갱신', '갱신', '새 인증서로 바꾸기', '갱신은 유통기한이 다가온 우유를 새 우유로 바꾸는 것과 같아요. 만료되기 전에 새 인증서를 받아서 바꿔 끼우면, 사이트를 쓰는 사람들은 아무것도 모른 채 계속 안전하게 접속할 수 있어요.'],
    ['issue', '발급', '발급', '인증 기관에서 인증서를 받아 오기', '발급은 주민센터에서 신분증을 새로 만들어 받는 것과 같아요. "이 사이트는 우리 학교 거예요"라고 증명하면, 인증 기관이 도장을 찍은 인증서를 만들어 줘요.'],
    ['deploy', '배포', '배포', '받은 인증서를 서버에 설치하기', '배포는 새로 받은 신분증을 실제로 지갑에 넣어 주는 일이에요. 인증서를 웹 서버 여러 대에 복사하고, 서버가 새 인증서를 쓰도록 다시 읽게 해요. 이 프로그램은 이 일을 자동으로 해 줘요.'],
    ['rollback', '롤백', '롤백', '문제가 생기면 이전 상태로 되돌리기', '롤백은 게임에서 "저장한 곳부터 다시 하기"와 같아요. 새 인증서를 넣었는데 서버가 이상해지면, 바로 예전 인증서로 되돌려서 사이트가 멈추지 않게 해요.'],
    ['chain', '체인 위험|중간 인증서|체인', '인증서 체인', '인증서를 믿게 해 주는 도장 줄', '인증서는 "선생님 → 교감 → 교장"처럼 줄줄이 보증을 받아요. 맨 위(루트)는 브라우저가 원래 믿는 기관이고, 가운데(중간 인증서)가 빠지면 줄이 끊겨서 브라우저가 믿지 못해요. "체인 위험"은 이 줄이 끊겼거나 약하다는 뜻이에요.'],
    ['san', 'SAN', 'SAN (주체 대체 이름)', '인증서가 지켜 주는 주소 목록', 'SAN은 인증서에 적힌 "이 신분증으로 들어갈 수 있는 주소 목록"이에요. 목록에 없는 주소로 접속하면 브라우저가 "이름이 달라요!" 하고 경고해요.'],
    ['wild', '와일드카드', '와일드카드 인증서', '여러 하위 주소를 한 번에', '와일드카드(*.hnu.kr)는 "hnu.kr로 끝나는 모든 집"에 쓸 수 있는 만능 신분증이에요. www.hnu.kr, mail.hnu.kr 처럼 앞부분이 달라도 하나로 다 돼요.'],
    ['serial', '일련번호', '일련번호', '인증서마다 붙은 고유 번호', '일련번호는 신분증에 적힌 번호처럼 인증서마다 하나뿐인 번호예요. 같은 이름의 인증서가 여러 장 있어도 이 번호로 어떤 것인지 구분해요.'],
    ['thumb', '지문', '지문(Thumbprint)', '인증서를 구별하는 짧은 요약값', '사람마다 손가락 지문이 다르듯, 인증서마다 계산하면 나오는 고유한 "지문"이 있어요. Windows(IIS)는 이 지문으로 어떤 인증서를 쓸지 찾아요.'],
    ['ca', 'CA|인증 기관', '인증 기관(CA)', '인증서를 만들어 주는 믿을 만한 곳', '인증 기관은 신분증을 만들어 주는 주민센터 같은 곳이에요. 브라우저는 이런 기관 목록을 미리 알고 있어서, 그 기관이 도장 찍은 인증서만 믿어요. RapidSSL, Let\'s Encrypt 같은 곳이 있어요.'],
    ['acme', 'ACME', 'ACME', '인증서를 자동으로 주고받는 약속', 'ACME는 사람이 서류를 쓰지 않아도 컴퓨터끼리 "인증서 주세요" - "증명해 봐" - "여기 있어요"를 자동으로 주고받는 약속(규칙)이에요. 덕분에 갱신을 사람이 안 해도 돼요.'],
    ['le', "Let's Encrypt", "Let's Encrypt", '무료로 인증서를 주는 인증 기관', "Let's Encrypt는 인증서를 무료로 만들어 주는 비영리 인증 기관이에요. 대신 90일마다 바꿔야 해서, 자동 갱신과 함께 써요."],
    ['eab', 'EAB', 'EAB (외부 계정 연결)', '유료 인증 기관 계정과 연결하는 열쇠', 'EAB는 유료 인증 기관이 "우리 고객 맞아요?"를 확인하려고 주는 회원 카드 번호와 비밀번호 같은 거예요. 이걸 넣으면 유료 인증서도 자동으로 받을 수 있어요.'],
    ['dns', 'DNS', 'DNS', '인터넷 주소록', 'DNS는 인터넷의 전화번호부예요. 사람이 "hnu.kr"이라고 치면, DNS가 "그 집 번호는 203.x.x.x야" 하고 컴퓨터가 찾아갈 주소를 알려 줘요.'],
    ['txt', 'TXT', 'TXT 레코드', 'DNS에 적어 두는 쪽지', 'TXT 레코드는 전화번호부 한쪽에 붙여 두는 메모 쪽지예요. 인증서를 받을 때 "이 주소는 정말 우리 것"임을 보여 주려고 인증 기관이 말한 암호를 여기에 잠깐 적어 둬요.'],
    ['caa', 'CAA', 'CAA 레코드', '이 주소에 인증서를 만들어도 되는 기관 목록', 'CAA는 "우리 집 신분증은 이 주민센터에서만 만들어 주세요"라고 적어 두는 표시예요. 여기에 없는 기관은 인증서를 만들어 주면 안 돼요.'],
    ['cname', 'CNAME', 'CNAME', '다른 주소로 넘겨 주는 표지판', 'CNAME은 "이 주소는 저 주소로 가세요"라는 화살표 표지판이에요.'],
    ['staging', '스테이징|시험 발급', '스테이징(시험 발급)', '진짜 대신 연습용으로 해 보기', '스테이징은 운동회 전 리허설이에요. 진짜 인증서 대신 연습용 인증서로 전 과정을 미리 해 보고, 문제없을 때 진짜로 해요. 연습용은 실제 서버에 넣지 않아요.'],
    ['approval', '승인', '승인', '다른 사람이 확인하고 허락하기', '승인은 "엄마, 이거 해도 돼요?" 하고 허락받는 단계예요. 새 인증서를 서버에 넣기 전에 정해진 사람이 확인하고 "좋아요"를 눌러야 배포돼요. 실수나 나쁜 변경을 막아 줘요.'],
    ['mfa', '2단계 인증|인증 앱|TOTP', '2단계 인증', '비밀번호 + 휴대폰 숫자로 한 번 더 확인', '2단계 인증은 문을 열 때 열쇠(비밀번호)와 휴대폰에 나오는 6자리 숫자 두 가지를 다 보여 주는 거예요. 누가 비밀번호를 알아내도 내 휴대폰이 없으면 들어올 수 없어요.'],
    ['audit', '감사 로그', '감사 로그', '누가 언제 무엇을 했는지 적은 일기장', '감사 로그는 CCTV 기록처럼 "누가, 언제, 무엇을 했는지"를 모두 적어 두는 일기장이에요. 나중에 몰래 고칠 수 없게 만들어서, 문제가 생기면 무슨 일이 있었는지 알아낼 수 있어요.'],
    ['integrity', '무결성', '무결성', '중간에 바뀌지 않았음', '무결성은 "아무도 몰래 고치지 않았어요"라는 뜻이에요. 봉투에 붙인 스티커가 그대로면 아무도 안 열어 본 것처럼, 기록이 그대로인지 검사해요.'],
    ['backup', '백업', '백업', '중요한 것을 따로 복사해 두기', '백업은 소중한 사진을 다른 곳에 한 장 더 복사해 두는 거예요. 서버가 고장 나도 백업이 있으면 새 서버에 그대로 되살릴 수 있어요.'],
    ['restore', '복구', '복구', '백업으로 원래대로 되살리기', '복구는 백업해 둔 복사본을 꺼내서 고장 나기 전 모습으로 되돌리는 거예요.'],
    ['encrypt', '암호화|평문', '암호화 / 평문', '남이 못 읽게 바꾸기 / 그대로 읽히는 글', '암호화는 편지를 우리끼리만 아는 비밀 글자로 바꿔 쓰는 거예요. 열쇠가 없으면 읽을 수 없어요. 반대로 "평문"은 아무나 읽을 수 있는 그냥 글이에요.'],
    ['perm600', '권한 600', '권한 600', '주인만 읽고 쓸 수 있는 파일', '권한 600은 "내 일기장은 나만 볼 수 있어요" 같은 설정이에요. 그 파일의 주인만 열어 보고 고칠 수 있고, 다른 사람은 못 봐요.'],
    ['tls', 'TLS|SSL', 'TLS / SSL', '인터넷 대화를 비밀로 지켜 주는 방법', 'TLS(옛 이름 SSL)는 브라우저와 서버가 나누는 이야기를 남이 엿듣지 못하게 비밀 통로를 만드는 방법이에요. 주소창의 자물쇠 표시가 바로 이거예요. 인증서는 이 통로를 만들 때 쓰여요.'],
    ['ssh', 'SSH', 'SSH', '다른 서버에 안전하게 접속하는 방법', 'SSH는 멀리 있는 서버에 비밀 통로로 들어가 명령을 내리는 방법이에요. 이 프로그램은 SSH로 각 서버에 들어가 인증서를 바꿔 끼워요. 서버에 따로 프로그램을 깔 필요가 없어요.'],
    ['webhook', '웹훅', '웹훅', '메신저로 자동 알림 보내기', '웹훅은 정해진 주소로 "알림 쪽지"를 휙 던지는 거예요. Teams나 Slack 방에 "인증서가 곧 만료돼요!" 같은 메시지가 자동으로 올라와요.'],
    ['smtp', 'SMTP', 'SMTP', '메일을 보내는 우체국', 'SMTP는 메일을 보내 주는 우체국이에요. 이 프로그램이 알림 메일을 보낼 때 학교 메일 서버(우체국)를 통해 보내요.'],
    ['ticket', '티켓', '티켓', '처리할 일을 등록하는 업무 카드', '티켓은 "이 일 해 주세요"라고 적어서 게시판에 붙이는 업무 카드예요. ServiceNow나 Jira 같은 업무 시스템에 자동으로 카드를 만들어 담당자가 놓치지 않게 해요.'],
    ['inventory', '인벤토리', '인벤토리', '관리하는 서버 목록', '인벤토리는 우리가 돌보는 서버들의 출석부예요. 서버마다 인증서가 언제 만료되는지 한눈에 볼 수 있어요.'],
    ['serving', '서빙', '서빙', '서버가 실제로 내보내는 것', '서빙은 식당에서 음식을 손님에게 내가는 것처럼, 서버가 접속한 사람에게 실제로 보여 주는 인증서를 말해요. 파일을 바꿨어도 서버가 새것을 "서빙"하는지 꼭 확인해요.'],
    ['timer', '타이머', '타이머', '정해진 시간에 자동 실행', '타이머는 알람 시계예요. 매일 정해진 시간이 되면 프로그램이 스스로 일어나 인증서 확인·갱신·백업을 해요.'],
    ['root', '루트', '루트', '가장 높은 권한 / 가장 위의 인증서', '루트는 "가장 꼭대기"라는 뜻이에요. 서버에서는 모든 걸 할 수 있는 관리자 계정이고, 인증서에서는 모두가 믿는 맨 위의 인증서예요.'],
  ];
  const isLatin = (s) => /^[A-Za-z' ]+$/.test(s);
  const byKey = new Map(TERMS.map((t) => [t[0], t]));
  const alts = [];
  TERMS.forEach(([key, pat]) => pat.split('|').forEach((w) => alts.push([w, key])));
  alts.sort((a, b) => b[0].length - a[0].length);
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const RE = new RegExp(alts.map(([w]) => (isLatin(w) ? `(?<![A-Za-z])${esc(w)}(?![A-Za-z])` : esc(w))).join('|'), 'g');
  const keyOf = new Map(alts.map(([w, k]) => [w, k]));

  const SKIP = 'button, a, input, select, option, textarea, code, pre, kbd, script, style, .cp-term, .badge, .cp-nav, .cp-crumbs, '
    + '.dropdown-menu, .cp-term-pop, .form-floating, .toast, .cp-brand, .cp-brand-lg, .cp-page-title, .cp-exp-name, .mono, .cp-page-sub, #cd-home-cards, .cp-hero-side h3, [data-no-term], [hidden], .visually-hidden';
  // 같은 화면(탭) 안에서 용어마다 한 번만: 운영 화면은 탭 단위, 그 밖은 카드·섹션 단위
  const SCOPES = ['[data-cd-pane]', '.modal-content', '.cp-page-head', '.cp-login-card', '.cp-hero-inner', '.card', 'section'];
  const scopeOf = (el) => { for (const q of SCOPES) { const s = el.closest(q); if (s) return s; } return document.body; };

  function makeBtn(key) {
    const t = byKey.get(key);
    const b = document.createElement('span');
    b.className = 'cp-term'; b.dataset.term = key; b.tabIndex = 0; b.setAttribute('role', 'button');
    b.setAttribute('aria-label', `용어 설명: ${t[2]} — ${t[3]}`);
    b.textContent = '?';
    return b;
  }
  function annotate(root) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode: (n) => (!n.nodeValue.trim() || !n.parentElement || n.parentElement.closest(SKIP) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
    });
    const nodes = []; while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach((node) => {
      let cur = node;
      while (cur) {
        RE.lastIndex = 0; let m, hit = null;
        const scope = scopeOf(cur.parentElement);
        while ((m = RE.exec(cur.nodeValue))) {
          const key = keyOf.get(m[0]);
          if (key && !scope.querySelector(`.cp-term[data-term="${key}"]`)) { hit = { m, key }; break; }
        }
        if (!hit) break;
        const rest = cur.splitText(hit.m.index + hit.m[0].length);
        cur.parentNode.insertBefore(makeBtn(hit.key), rest);
        cur = rest;
      }
    });
  }

  // ---------------------------------------------------------------- 설명 말풍선(자체 구현 — 화면에 하나만)
  let tip = null, owner = null, pinned = null, hideTimer = null;
  function ensureTip() {
    if (tip) return tip;
    tip = document.createElement('div'); tip.className = 'cp-term-pop'; tip.id = 'cp-term-pop'; tip.setAttribute('role', 'tooltip'); tip.hidden = true;
    const h = document.createElement('div'); h.className = 'cp-term-head';
    const cap = document.createElement('div'); cap.className = 'cp-term-cap';
    const kid = document.createElement('div'); kid.className = 'cp-term-kid';
    const foot = document.createElement('div'); foot.className = 'cp-term-foot';
    tip.append(h, cap, kid, foot); document.body.append(tip);
    tip.addEventListener('mouseenter', () => clearTimeout(hideTimer));
    tip.addEventListener('mouseleave', () => hideSoon());
    return tip;
  }
  function place(el) {
    const r = el.getBoundingClientRect(), t = tip, gap = 8, m = 12;
    t.style.left = '0px'; t.style.top = '0px';
    const w = t.offsetWidth, h = t.offsetHeight, vw = document.documentElement.clientWidth, vh = window.innerHeight;
    let top = r.bottom + gap, below = true;
    if (top + h > vh - m && r.top - gap - h > m) { top = r.top - gap - h; below = false; }
    let left = r.left + r.width / 2 - w / 2; left = Math.max(m, Math.min(left, vw - w - m));
    t.style.left = `${left + window.scrollX}px`; t.style.top = `${top + window.scrollY}px`;
    t.dataset.side = below ? 'bottom' : 'top';
    t.style.setProperty('--arrow-x', `${Math.max(14, Math.min(w - 14, r.left + r.width / 2 - left))}px`);
  }
  function show(el) {
    clearTimeout(hideTimer); ensureTip();
    if (pinned && pinned !== el) return;            // 고정된 설명이 있으면 다른 설명으로 바꾸지 않는다
    const t = byKey.get(el.dataset.term);
    tip.children[0].textContent = t[2]; tip.children[1].textContent = t[3]; tip.children[2].textContent = t[4];
    tip.children[3].textContent = pinned === el ? '다시 누르거나 Esc 를 누르면 닫혀요' : '누르면 설명이 고정돼요';
    if (owner && owner !== el) owner.removeAttribute('aria-describedby');
    owner = el; el.setAttribute('aria-describedby', 'cp-term-pop');
    tip.hidden = false; place(el); tip.classList.add('is-on');
  }
  function hide() {
    if (!tip) return; tip.classList.remove('is-on'); tip.hidden = true;
    if (owner) owner.removeAttribute('aria-describedby'); owner = null;
  }
  function hideSoon() { clearTimeout(hideTimer); hideTimer = setTimeout(() => { if (!pinned && !(tip && tip.matches(':hover'))) hide(); }, 160); }
  function unpin() { if (pinned) { pinned.classList.remove('is-pinned'); pinned = null; } hide(); }
  const termOf = (e) => (e.target && e.target.closest ? e.target.closest('.cp-term') : null);

  document.addEventListener('mouseover', (e) => { const el = termOf(e); if (el && !el.contains(e.relatedTarget)) show(el); });
  document.addEventListener('mouseout', (e) => { const el = termOf(e); if (el && !el.contains(e.relatedTarget)) hideSoon(); });
  document.addEventListener('focusin', (e) => { const el = termOf(e); if (el) show(el); });
  document.addEventListener('focusout', (e) => { if (termOf(e)) hideSoon(); });
  // 캡처 단계에서 처리: 접히는 카드 머리글·표 행 클릭 같은 부모 동작이 같이 일어나지 않게 막는다
  document.addEventListener('click', (e) => {
    const el = termOf(e);
    if (el) {
      e.preventDefault(); e.stopPropagation();
      if (pinned === el) { unpin(); return; }
      if (pinned) pinned.classList.remove('is-pinned');
      pinned = el; el.classList.add('is-pinned'); show(el); return;
    }
    if (pinned && !(tip && tip.contains(e.target))) unpin();
  }, true);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && tip && !tip.hidden) { unpin(); }
    const el = termOf(e); if (el && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); el.click(); }
  });
  window.addEventListener('resize', () => { if (owner && !tip.hidden) place(owner); });
  window.addEventListener('scroll', () => { if (owner && !tip.hidden) { if (owner.isConnected) place(owner); else unpin(); } }, true);

  // ---------------------------------------------------------------- 자동 적용
  let queued = false;
  const run = () => { queued = false; observer.disconnect(); try { annotate(document.body); } finally { observer.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['hidden'] }); } };
  const observer = new MutationObserver(() => { if (!queued) { queued = true; setTimeout(run, 120); } });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', run); else run();
  window.cpGlossary = { terms: TERMS.map((t) => ({ key: t[0], title: t[2], caption: t[3] })), refresh: run };
})();
