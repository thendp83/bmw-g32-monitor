#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
G32 620d 진단 콘솔 — 배터리 교체 등록(31 01 F030) 단위 테스트

index.html 안의 순수 로직 블록(@core / @spec / @dash / @reg)을 그대로 추출해 quickjs로 실행한다.
앱이 실제로 쓰는 요청 문자열·응답 판정·NRC 해석·전/후 비교·실행 차단 규칙을 그대로 검사한다(사본 아님).

실행:
    python3 tests/test_battery_registration.py

검사 항목
  1) 요청 문자열 31 01 F030 / 결과 조회 31 03 F030
  2) 긍정 응답 71 01 F0 30 해석 (앞에 붙은 주소 바이트 F1·12 허용, 다른 루틴 ID는 무시)
  3) 부정 응답 7F 31 xx → 세션 재시도(NRC 7E/7F) / 조건 불충족(22) / 보안(33) / 미지원(11) 구분
  4) NRC 0x78(처리 중) → 결과 재조회 경로
  5) 실차 ELM327 텍스트 → parseMessages → regParseMsgs → regInterpret 전 구간
  6) 등록 전/후 40AA(교체 이력) 비교 — 실차 스캔 값 0회 → 1회
  7) 실행 차단 규칙(연결·초기화·확인 체크·중복 실행)
  8) 결과 문구 모델
  9) 화면 구조 — 확인 모달이 있고 window.confirm/alert 를 쓰지 않으며, [실행]은 처음에 비활성
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = os.path.join(ROOT, 'index.html')
SCAN = os.path.join(ROOT, 'scans', '2026-11-29-dpf-scan.txt')

BLOCKS = ['core', 'spec', 'dash', 'reg']


def block(html, name):
    m = re.search(r'/\* ===== @%s:start ===== \*/(.*?)/\* ===== @%s:end ===== \*/' % (name, name), html, re.S)
    if not m:
        raise SystemExit('index.html에서 @%s 블록을 찾지 못했습니다' % name)
    return m.group(1)


def read_scan_40aa():
    """실차 스캔의 40AA HEX (교체 0회) — 등록 전 값으로 쓴다."""
    text = open(SCAN, encoding='utf-8').read()
    m = re.search(r'^40AA\s*\|\s*612\s*\|\s*\d+\s*\|\s*([0-9A-F ]+?)\s*\|', text, re.M)
    if not m:
        raise SystemExit('스캔 로그에서 40AA를 찾지 못했습니다')
    return m.group(1).replace(' ', '')


JS = r"""
var RESULT = {};

/* ELM327 로그 텍스트 만들기 (ATS0 · ATH1 · 헤더 612, 단일 프레임) */
function tPad(a) { while (a.length < 8) { a.push(0xAA); } return a; }
function tLine(hex) {
  var p = hexBytes(hex);
  var fr = [p.length];
  for (var i = 0; i < p.length; i++) { fr.push(p[i]); }
  return '612' + toHex(tPad(fr));
}
function tInterpret(hex, triedExt) {
  var msgs = parseMessages(tLine(hex), { headers: true, hdrLen: 3 });
  var parsed = regParseMsgs(msgs);
  var v = regInterpret(parsed, !!triedExt);
  return {
    pos: !!parsed.pos, neg: !!parsed.neg, pending: !!parsed.pending, other: parsed.other,
    verdict: v.verdict, nrc: (v.nrc === null || v.nrc === undefined) ? null : v.nrc, msg: v.msg,
    extra: parsed.pos ? parsed.pos.extra.length : -1
  };
}

/* 1) 요청 문자열 */
RESULT.req = { main: regRequestHex(), result: regResultRequestHex(), followup: regFollowup() };

/* 2) 긍정 응답 · 주소 바이트 · 다른 루틴 */
RESULT.parse = {
  plain: regParsePayload(hexBytes('7101F030')),
  with12: regParsePayload(hexBytes('127101F030')),
  withF112: regParsePayload(hexBytes('F1127101F03000')),
  status: regParsePayload(hexBytes('7101F03001')),
  wrongId: regParsePayload(hexBytes('7101F031')),
  short: regParsePayload(hexBytes('7101')),
  empty: regParsePayload([])
};

/* 3) NRC 별 판정 */
RESULT.nrc = {
  session7f: tInterpret('7F317F', false),
  session7e: tInterpret('7F317E', false),
  sessionRetried: tInterpret('7F317F', true),
  condition: tInterpret('7F3122', false),
  security: tInterpret('7F3133', false),
  unsupported: tInterpret('7F3111', false),
  pending: tInterpret('7F3178', false),
  none: tInterpret('NODATA', false),
  success: tInterpret('7101F030', false),
  successExtra: tInterpret('7101F0300100', false)
};

/* 4) 0x78 뒤 같은 응답에 최종 긍정이 오는 경우 */
(function () {
  var msgs = parseMessages(tLine('7F3178') + '\n' + tLine('7101F030'), { headers: true, hdrLen: 3 });
  var parsed = regParseMsgs(msgs);
  var v = regInterpret(parsed, false);
  RESULT.pendingThenOk = { pending: parsed.pending, pos: !!parsed.pos, verdict: v.verdict };
})();

/* 5) 실행 차단 규칙 */
RESULT.block = [
  regBlockReason({ connected: false, initialized: true, confirmed: true, running: false }),
  regBlockReason({ connected: true, initialized: false, confirmed: true, running: false }),
  regBlockReason({ connected: true, initialized: true, confirmed: false, running: false }),
  regBlockReason({ connected: true, initialized: true, confirmed: true, running: true }),
  regBlockReason({ connected: true, initialized: true, confirmed: true, running: false })
];

/* 6) 전/후 40AA 비교 */
RESULT.verify = {
  changed: regVerify(BEFORE40AA, AFTER40AA),
  same: regVerify(BEFORE40AA, BEFORE40AA),
  noBefore: regVerify(null, AFTER40AA),
  noAfter: regVerify(BEFORE40AA, null),
  afterCount: decode40AA(AFTER40AA).count
};

/* 7) 결과 문구 */
RESULT.outcome = {
  success: regOutcomeModel({ verdict: 'success', msg: 'x' }, regVerify(BEFORE40AA, AFTER40AA)),
  successSame: regOutcomeModel({ verdict: 'success', msg: 'x' }, regVerify(BEFORE40AA, BEFORE40AA)),
  successNoVerify: regOutcomeModel({ verdict: 'success', msg: 'x' }, regVerify(BEFORE40AA, null)),
  fail: regOutcomeModel(regInterpret(regParseMsgs(parseMessages(tLine('7F3122'), { headers: true, hdrLen: 3 })), false), null),
  none: regOutcomeModel({ verdict: 'none', msg: '응답이 없습니다' }, null),
  error: regOutcomeModel({ verdict: 'error', msg: '통신 오류: x' }, null)
};

JSON.stringify(RESULT);
"""


class Checker:
    def __init__(self):
        self.fail = 0
        self.pass_ = 0

    def eq(self, name, got, want):
        if got == want:
            self.pass_ += 1
        else:
            self.fail += 1
            print('  ✗ %s\n     got  %r\n     want %r' % (name, got, want))

    def true(self, name, got):
        self.eq(name, bool(got), True)

    def contains(self, name, got, needle):
        if isinstance(got, str) and needle in got:
            self.pass_ += 1
        else:
            self.fail += 1
            print('  ✗ %s — %r 안에 %r 없음' % (name, got, needle))


def main():
    import quickjs

    html = open(HTML, encoding='utf-8').read()
    src = '\n'.join(block(html, b) for b in BLOCKS)

    before = read_scan_40aa()
    # 등록이 성공했다고 가정한 뒤의 40AA — 교체 1회, 마지막 설치 7584일 (앱이 읽는 9바이트 구조)
    after = '01' + '0000' + '0000' + '1DA0' + '0000'

    ctx = quickjs.Context()
    ctx.eval(src)
    ctx.eval('var BEFORE40AA = hexBytes(%s);' % json.dumps(before))
    ctx.eval('var AFTER40AA = hexBytes(%s);' % json.dumps(after))
    res = json.loads(ctx.eval(JS))

    c = Checker()

    print('== 1. 요청 문자열 ==')
    c.eq('31 01 F030', res['req']['main'], '3101F030')
    c.eq('31 03 F030 (결과 조회)', res['req']['result'], '3103F030')
    c.eq('regFollowup()', res['req']['followup'], '3103F030')

    print('== 2. 응답 해석 ==')
    p = res['parse']
    c.eq('긍정 응답 kind', p['plain']['kind'], 'pos')
    c.eq('긍정 응답 offset 0', p['plain']['off'], 0)
    c.eq('긍정 응답 extra 0바이트', p['plain']['extra'], [])
    c.eq('주소 12 앞에 붙어도 인식', [p['with12']['kind'], p['with12']['off']], ['pos', 1])
    c.eq('주소 F1 12 앞에 붙어도 인식', [p['withF112']['kind'], p['withF112']['off']], ['pos', 2])
    c.eq('상태 레코드 1바이트', p['status']['extra'], [1])
    c.eq('다른 루틴 ID(F031) 무시', p['wrongId'], None)
    c.eq('짧은 응답 무시', p['short'], None)
    c.eq('빈 응답', p['empty'], None)

    print('== 3. NRC 판정 ==')
    n = res['nrc']
    c.eq('7F 31 7F → 확장 세션 재시도', n['session7f']['verdict'], 'extended')
    c.eq('7F 31 7E → 확장 세션 재시도', n['session7e']['verdict'], 'extended')
    c.eq('확장 세션에서도 7F → 실패', n['sessionRetried']['verdict'], 'fail')
    c.contains('확장 세션 실패 문구', n['sessionRetried']['msg'], '확장 세션에서도')
    c.eq('NRC 0x22 → 실패', n['condition']['verdict'], 'fail')
    c.eq('NRC 0x22 코드', n['condition']['nrc'], 0x22)
    c.contains('0x22 안내에 시동/진단모드', n['condition']['msg'], '진단모드')
    c.eq('NRC 0x33 → 실패', n['security']['verdict'], 'fail')
    c.contains('0x33 안내에 ISTA', n['security']['msg'], 'ISTA')
    c.eq('NRC 0x11 → 실패', n['unsupported']['verdict'], 'fail')
    c.contains('0x11 안내에 BDC', n['unsupported']['msg'], 'BDC')
    c.eq('NRC 0x78 → 대기', n['pending']['verdict'], 'wait')
    c.eq('응답 없음 → none', n['none']['verdict'], 'none')
    c.eq('긍정 응답 → success', n['success']['verdict'], 'success')
    c.contains('성공 문구', n['success']['msg'], '성공')
    c.contains('상태 레코드 표시', n['successExtra']['msg'], '01')

    print('== 4. 0x78 뒤 최종 응답 ==')
    c.eq('pending 기록', res['pendingThenOk']['pending'], True)
    c.eq('최종 긍정 응답 채택', res['pendingThenOk']['verdict'], 'success')

    print('== 5. 실행 차단 규칙 ==')
    b = res['block']
    c.contains('미연결', b[0], '연결')
    c.contains('미초기화', b[1], '초기화')
    c.contains('체크 안 함', b[2], '체크박스')
    c.contains('중복 실행', b[3], '실행 중')
    c.eq('모두 통과', b[4], '')

    print('== 6. 등록 전/후 40AA 비교 ==')
    v = res['verify']
    c.eq('실차 40AA 교체 0회', decode_count(before), 0)
    c.eq('등록 후 40AA 교체 1회', v['afterCount'], 1)
    c.eq('변화 감지', v['changed']['changed'], True)
    c.eq('전 → 후', [v['changed']['from'], v['changed']['to']], [0, 1])
    c.contains('변화 문구', v['changed']['text'], '0회 → 1회')
    c.eq('변화 없음 감지', v['same']['changed'], False)
    c.contains('변화 없음 문구', v['same']['text'], '변화 없음')
    c.eq('이전 값 없음 → checked False', v['noBefore']['checked'], False)
    c.eq('이후 값 없음 → checked False', v['noAfter']['checked'], False)

    print('== 7. 결과 문구 ==')
    o = res['outcome']
    c.eq('성공 cls', o['success']['cls'], 'ok')
    c.contains('성공 문구', o['success']['text'], '등록 성공')
    c.eq('성공했는데 이력 변화 없음 → warn', o['successSame']['cls'], 'warn')
    c.eq('성공 + 재확인 실패 → warn', o['successNoVerify']['cls'], 'warn')
    c.eq('실패 cls', o['fail']['cls'], 'bad')
    c.contains('실패 문구', o['fail']['text'], '등록 실패')
    c.eq('응답 없음 cls', o['none']['cls'], 'bad')
    c.eq('오류 cls', o['error']['cls'], 'bad')

    print('== 8. 화면 구조 (확인 절차) ==')
    c.eq('window.confirm 미사용', bool(re.search(r'window\.confirm\s*\(|\bconfirm\s*\(', html)), False)
    c.eq('alert 미사용', bool(re.search(r'(window\.)?\balert\s*\(', html)), False)
    c.true('[배터리 교체 등록] 버튼', 'id="btn-bat-reg"' in html)
    c.true('확인 모달', 'id="modal-bat-reg"' in html)
    c.true('모달 안 체크박스', 'id="chk-bat-reg"' in html)
    m = re.search(r'<button[^>]*id="btn-bat-reg-go"[^>]*>', html)
    c.true('[실행] 버튼 존재', bool(m))
    c.eq('[실행] 버튼은 처음에 비활성', bool(m) and 'disabled' in m.group(0), True)
    c.true('1단계 경고: 실제 교체 후', '실제로 새 배터리를 장착한 뒤에만' in html)
    c.true('2단계 경고: 105Ah 코딩 먼저', '105Ah' in html and '용량 코딩을 먼저' in html)
    c.true('3단계 경고: 진단모드/키 ON', '진단모드' in html)
    c.true('확인 체크 문구', '코딩)을 완료했습니다' in html)
    c.true('모달→실행 연결', 'btn-bat-reg-go' in html and 'batteryRegister' in html)
    c.true('기본 세션 복귀 코드', 'REG.defSession' in html)
    c.eq('루틴 명령은 대상 접두(obdCmd)를 거친다', bool(re.search(r'send\(REG\.', html)), False)
    c.true('성공 후 40AA·40A9 재조회', "verifyDids: ['40AA', '40A9']" in html)

    print('\n통과 %d · 실패 %d' % (c.pass_, c.fail))
    if c.fail:
        print('테스트 실패')
        return 1
    print('배터리 교체 등록 로직이 기대값과 일치합니다.')
    return 0


def decode_count(hexstr):
    b = bytes.fromhex(hexstr)
    return b[0] if len(b) >= 1 else None


if __name__ == '__main__':
    sys.exit(main())
