// 설정·운영 화면 브라우저 스모크: node tests/ui_cd_smoke.js <baseUrl> <user> <password>  (실패 시 종료 코드 1)
const { chromium } = require('playwright');
(async () => {
  const [base, user, pass] = process.argv.slice(2);
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: 'ko-KR' });
  const page = await ctx.newPage();
  const errs = [], fails = [];
  page.on('pageerror', (e) => errs.push(String(e)));
  page.on('response', (r) => { if (r.status() >= 500) errs.push(`http ${r.status()} ${r.url()}`); });
  const ok = (cond, msg) => { if (!cond) fails.push(msg); };
  await page.goto(base);
  await page.fill('#login-user', user); await page.fill('#login-pass', pass); await page.click('#login-btn');
  await page.waitForSelector('#app-view:not([hidden])');
  // 관리자는 로그인하면 바로 대시보드(운영)로 들어온다
  ok((await page.locator('#crumb-page').innerText()) === '대시보드', '관리자 첫 화면 = 대시보드');
  await page.waitForSelector('#cd-home-checklist tr');
  ok((await page.locator('#cd-home-checklist tr').count()) >= 8, '체크리스트 항목 수');
  ok((await page.locator('#cd-home-cards .card').count()) === 5, '요약 카드 5개');
  ok((await page.locator('#cd-home-todo li').count()) >= 1, '지금 확인할 일');
  ok(/필수 \d+\/\d+ 완료/.test(await page.locator('#cd-home-progress').innerText()), '진행률 표시');
  ok(/^\d+%$/.test(await page.locator('#cd-hero-pct').innerText()), '요약 배너 완료율');
  ok((await page.locator('#cd-hero-exp .cp-exp-row').count()) >= 1, '만료 타임라인 행');
  ok((await page.locator('#cd-hero-cta button').count()) >= 1, '요약 배너 바로가기');
  const fonts = await page.evaluate(async () => { await document.fonts.ready;
    return { body: getComputedStyle(document.body).fontFamily, loaded: [...document.fonts].filter((f) => f.family.replace(/"/g, '') === 'GmarketSans' && f.status === 'loaded').length }; });
  ok(fonts.body.startsWith('GmarketSans'), 'G마켓 산스 글꼴 지정');
  ok(fonts.loaded >= 2, 'G마켓 산스 글꼴 로드(내장 파일)');
  // 사이드바 메뉴 전환: 해당 화면만 표시, 활성 표시·이동 경로 갱신
  for (const t of ['certs', 'notify', 'backup', 'home']) {
    await page.click(`#main-tabs [data-cd-tab="${t}"]`);
    ok(await page.locator(`[data-cd-pane="${t}"]`).isVisible(), `${t} 화면 표시`);
    ok((await page.locator('[data-cd-pane]:visible').count()) === 1, `${t} 화면만 표시`);
    ok((await page.locator(`#main-tabs [data-cd-tab="${t}"].active`).count()) === 1, `${t} 메뉴 활성`);
  }
  ok((await page.locator('#main-tabs .cp-nav-link.active').count()) === 1, '활성 메뉴는 하나');
  await page.click('#main-tabs [data-cd-tab="notify"]');
  ok((await page.locator('#cd-channel-rows tr').count()) === 3, '채널 요약 3행');
  ok((await page.locator('#cd-mail-collapse.show').count()) === 0, '메일 설정은 처음에 접힘');
  // 체크리스트 → 이동 버튼이 해당 설정을 펼친다
  await page.click('#main-tabs [data-cd-tab="home"]');
  await page.locator('#cd-home-checklist tr', { hasText: '메일을 설정했다' }).locator('button').click();
  await page.waitForTimeout(500);
  ok(await page.locator('[data-cd-pane="notify"]').isVisible(), '이동 후 알림 탭');
  ok((await page.locator('#cd-mail-collapse.show').count()) === 1, '이동 후 메일 설정 펼침');
  // 인증서·승인, 백업 내용
  await page.click('#main-tabs [data-cd-tab="certs"]');
  ok(await page.locator('#cd-approvals-card').isVisible(), '승인 카드 표시');
  await page.click('#main-tabs [data-cd-tab="backup"]');
  ok((await page.locator('#cd-bk-body').innerText()).includes('보관 위치'), '백업 카드 내용');
  // 용어 도우미(?): 탭마다 용어당 한 번, 마우스 올리면 쉬운 설명, 누르면 고정·Esc 로 닫힘, 부모 동작(접기) 막음
  await page.click('#main-tabs [data-cd-tab="notify"]'); await page.waitForTimeout(500);
  const terms = await page.evaluate(() => [...document.querySelectorAll('[data-cd-pane="notify"] .cp-term')].map((e) => e.dataset.term));
  ok(terms.length >= 3 && terms.length === new Set(terms).size, `알림 탭 용어 표시·중복 없음 (${terms.join(',')})`);
  const wt = page.locator('[data-cd-pane="notify"] .cp-term[data-term="webhook"]').first();
  await wt.hover(); await page.waitForSelector('.cp-term-pop.is-on');
  ok((await page.locator('.cp-term-pop').innerText()).includes('알림 쪽지'), '마우스 올리면 쉬운 설명');
  ok((await wt.getAttribute('aria-describedby')) === 'cp-term-pop', '설명과 용어 연결(접근성)');
  const openBefore = await page.locator('.collapse.show').count();
  await wt.click(); await page.mouse.move(2, 2); await page.waitForTimeout(400);
  ok((await page.locator('.cp-term-pop.is-on').count()) === 1, '누르면 설명 고정');
  ok((await page.locator('.collapse.show').count()) === openBefore, '용어를 눌러도 카드가 접히거나 펼쳐지지 않음');
  await page.keyboard.press('Escape'); await page.waitForTimeout(200);
  ok((await page.locator('.cp-term-pop.is-on').count()) === 0, 'Esc 로 설명 닫힘');
  // 감사 로그: 한글 이벤트 이름
  await page.click('#main-tabs [data-view="audit"]'); await page.waitForTimeout(600);
  ok((await page.locator('#crumb-page').innerText()) === '감사 로그', '이동 경로 갱신');
  ok((await page.locator('#audit-body').innerText()).includes('로그인'), '감사 로그 한글 라벨');
  // 모바일 폭에서 가로 넘침 없음
  await page.setViewportSize({ width: 390, height: 800 });
  for (const t of ['home', 'certs', 'notify', 'backup']) {
    await page.click('#sidebar-toggle'); await page.waitForTimeout(400);
    await page.click(`#main-tabs [data-cd-tab="${t}"]`); await page.waitForTimeout(500);
    ok(!(await page.evaluate(() => document.getElementById('sidebar').classList.contains('show'))), `모바일 ${t} 이동 후 메뉴 닫힘`);
    ok(!(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 2)), `모바일 ${t} 가로 넘침 없음`);
  }
  await browser.close();
  if (errs.length) fails.push('페이지 오류: ' + errs.join(' | '));
  if (fails.length) { console.error('FAIL\n' + fails.join('\n')); process.exit(1); }
  console.log('UI_OK');
})().catch((e) => { console.error(e); process.exit(1); });
