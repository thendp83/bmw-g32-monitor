#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
G32 620d 진단 콘솔 — 2단계 대시보드 단위 테스트

index.html 안의 순수 로직 블록(@core / @spec / @dash)을 그대로 추출해 quickjs로 실행한다.
즉 앱이 실제로 쓰는 파서·디코더·표시 문자열을 그대로 검사한다(사본 아님).

실행:
    python3 tests/test_dashboard.py

검사 항목
  1) scans/2026-11-29-dpf-scan.txt 의 실차 응답 27개 → 기대값(브리프에 적힌 값) 일치
  2) 다중프레임(ISO-TP FF/CF) 복합블록 40A9·40AA·40AB·40AE 해석
  3) NRC(7F 22 31) 기록
  4) DID 에코 불일치 응답 폐기 (62 XX XX ≠ 요청 DID)
  5) 다중프레임 꼬리 오염(13b1f6a에서 고친 버그) 재발 방지
  6) 검댕 상태 배지 경계값
  7) 값이 없을 때 표시 문자열
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = os.path.join(ROOT, 'index.html')
SCAN = os.path.join(ROOT, 'scans', '2026-11-29-dpf-scan.txt')

# 대시보드가 읽는 27개 DID 와 브리프의 기대값
EXPECTED_DIDS = [
    '44AC', '44C1', '44BD', '44F8', '4347', '434A', '44BB', '44C0', '44C2',
    '44BF', '44C7', '44B8',
    '43C1', '43C2', '5899', '589A', '5868', '40A9', '40AA', '40AB', '40AE',
    '427F', '4C17', '4619', '42BF', '50A6', '46B1',
]


def block(html, name):
    m = re.search(r'/\* ===== @%s:start ===== \*/(.*?)/\* ===== @%s:end ===== \*/' % (name, name), html, re.S)
    if not m:
        raise SystemExit('index.html에서 @%s 블록을 찾지 못했습니다' % name)
    return m.group(1)


def read_scan():
    """스캔 로그 → {DID: 'HEX'} — 로그 중간에 두 줄이 붙은 곳이 있어 줄 단위 대신 정규식으로 긁는다."""
    text = open(SCAN, encoding='utf-8').read()
    out = {}
    for did, _ln, data in re.findall(r'([0-9A-F]{4})\s*\|\s*612\s*\|\s*(\d+)\s*\|\s*([0-9A-F ]+?)\s*\|', text):
        out[did] = data.replace(' ', '')
    return out


JS_HELPERS = r"""
/* ---- 테스트 보조: ELM327 응답 텍스트 만들기 (ATS0 · ATH1, 8바이트 CAN 프레임) ---- */
function tPad(a) { while (a.length < 8) { a.push(0xAA); } return a; }

function tFrames(hex) {
  var p = hexBytes(hex);
  var out = [];
  if (p.length <= 7) {
    var sf = [p.length];
    for (var i = 0; i < p.length; i++) { sf.push(p[i]); }
    out.push(toHex(tPad(sf)));
  } else {
    var ff = [0x10 | ((p.length >> 8) & 15), p.length & 255];
    for (var k = 0; k < 6; k++) { ff.push(p[k]); }
    out.push(toHex(ff));
    var off = 6, sn = 1;
    while (off < p.length) {
      var cf = [0x20 | (sn & 15)];
      for (var q = 0; q < 7 && off < p.length; q++, off++) { cf.push(p[off]); }
      out.push(toHex(tPad(cf)));
      sn += 1;
    }
  }
  return out;
}

/* entries: [[did, dataHex], ...] → ELM327 로그 텍스트(헤더 612) */
function tElm(entries) {
  var lines = [];
  for (var i = 0; i < entries.length; i++) {
    var fr = tFrames('62' + entries[i][0] + entries[i][1]);
    for (var k = 0; k < fr.length; k++) { lines.push('612' + fr[k]); }
  }
  return lines.join('\n');
}

function tDecode(text) {
  var msgs = parseMessages(text, { headers: true, hdrLen: 3 });
  var values = {};
  var report = {};
  for (var i = 0; i < DASH_READ.length; i++) {
    var did = DASH_READ[i];
    var d = decodeDid22Msgs(msgs, did);
    report[did] = { pos: d.pos.length, neg: d.neg.length, echoMiss: d.echoMiss };
    if (d.pos.length) { values[did] = Array.prototype.slice.call(d.pos[0].data); }
  }
  return { values: values, report: report, frames: msgs.length };
}

function tRound(v) { return (v === null || v === undefined) ? null : Math.round(v * 10000) / 10000; }

var RESULT = {};

/* 1) 실차 스캔 27개 */
(function () {
  var entries = [];
  for (var i = 0; i < DASH_READ.length; i++) {
    var did = DASH_READ[i];
    if (SCAN_DATA[did]) { entries.push([did, SCAN_DATA[did]]); }
  }
  var r = tDecode(tElm(entries));
  var m = dashModel(r.values);
  RESULT.scan = {
    dids: entries.length,
    frames: r.frames,
    report: r.report,
    lengths: (function () { var o = {}; for (var k in r.values) { o[k] = r.values[k].length; } return o; })(),
    model: m,
    nums: {
      soot: tRound(m.dpf.soot), sim: tRound(m.dpf.sim), ash: tRound(m.dpf.ash),
      dp: tRound(m.dpf.dp), tCat: tRound(m.dpf.tCat), tDpf: tRound(m.dpf.tDpf),
      since: tRound(m.dpf.since), cycle: tRound(m.dpf.cycle), count: tRound(m.dpf.count),
      volt: tRound(m.battery.volt), soc: tRound(m.battery.soc), soh: tRound(m.battery.soh),
      temp: tRound(m.battery.temp), rpm: tRound(m.engine.rpm), speed: tRound(m.engine.speed),
      cool: tRound(m.engine.cool), oil: tRound(m.engine.oil),
      ambient: tRound(m.engine.ambient), odo: tRound(m.engine.odo),
      res: tRound(m.battery.res !== undefined ? m.battery.res : null)
    }
  };
  RESULT.blocks = {
    a9: decode40A9(r.values['40A9']),
    aa: decode40AA(r.values['40AA']),
    ab: decode40AB(r.values['40AB']),
    ae: decode40AE(r.values['40AE'])
  };
})();

/* 2) NRC 기록 */
(function () {
  var text = '612' + '037F2231' + 'AAAAAAAA';   /* 7F 22 31 = requestOutOfRange */
  var msgs = parseMessages(text, { headers: true, hdrLen: 3 });
  var d = decodeDid22Msgs(msgs, '44AC');
  RESULT.nrc = { pos: d.pos.length, neg: d.neg.length, code: d.neg.length ? d.neg[0].nrc : null };
})();

/* 3) DID 에코 불일치 → 버림 */
(function () {
  var text = tElm([['44AC', '00A0']]);
  var msgs = parseMessages(text, { headers: true, hdrLen: 3 });
  var d = decodeDid22Msgs(msgs, '44AD');
  RESULT.echo = { pos: d.pos.length, echoMiss: d.echoMiss };
})();

/* 4) 다중프레임 꼬리 오염 — 선언 길이를 넘는 바이트는 붙지 않아야 한다 */
(function () {
  /* 62 44 AC + 9바이트(총 12) 를 선언하는 FF + 7바이트 CF 에 꼬리 4바이트를 더 붙인다 */
  var payload = hexBytes('6244AC' + '00A000A000A000A000');
  var ff = [0x10, payload.length];
  for (var i = 0; i < 6; i++) { ff.push(payload[i]); }
  var rest = [];
  for (var k = 6; k < payload.length; k++) { rest.push(payload[k]); }
  var cf = [0x21];
  for (var q = 0; q < rest.length; q++) { cf.push(rest[q]); }
  cf.push(0x02); cf.push(0xEF); cf.push(0x0C); cf.push(0x30);   /* 41AC~41B1 에 붙던 꼬리 */
  var text = '612' + toHex(ff) + '\n612' + toHex(cf);
  var msgs = parseMessages(text, { headers: true, hdrLen: 3 });
  var d = decodeDid22Msgs(msgs, '44AC');
  RESULT.tail = {
    msgs: msgs.length,
    len: d.pos.length ? d.pos[0].data.length : -1,
    hex: d.pos.length ? toHex(d.pos[0].data) : ''
  };
})();

/* 5) 검댕 상태 경계값 */
(function () {
  RESULT.soot = [
    sootState(null).label, sootState(19.9).label, sootState(20).label,
    sootState(26.9).label, sootState(27).label, sootState(41.2).label
  ];
})();

/* 6) 값이 없을 때 */
(function () {
  var m = dashModel({});
  RESULT.empty = {
    soot: m.dpf.sootText, volt: m.battery.voltText, soc: m.battery.socText,
    cap: m.battery.capText, regen: m.dpf.regenText, badge: m.dpf.state.label,
    rpm: m.engine.rpmText, odo: m.engine.odoText, sohBadge: m.battery.sohReference
  };
})();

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

    def close(self, name, got, want, tol=0.0005):
        if got is None:
            self.fail += 1
            print('  ✗ %s — 값 없음 (want %r)' % (name, want))
        elif abs(got - want) <= tol:
            self.pass_ += 1
        else:
            self.fail += 1
            print('  ✗ %s — got %r / want %r' % (name, got, want))


def main():
    import quickjs

    html = open(HTML, encoding='utf-8').read()
    src = '\n'.join([block(html, 'core'), block(html, 'spec'), block(html, 'dash')])
    scan = read_scan()

    missing = [d for d in EXPECTED_DIDS if d not in scan]
    if missing:
        raise SystemExit('스캔 로그에 없는 DID: %s' % missing)

    ctx = quickjs.Context()
    ctx.eval('var SCAN_DATA = %s;' % json.dumps({d: scan[d] for d in EXPECTED_DIDS}))
    ctx.eval(src)
    raw = ctx.eval(JS_HELPERS)
    res = json.loads(raw)

    c = Checker()

    print('== 1. 실차 스캔(2026-11-29-dpf-scan.txt) 27개 DID ==')
    c.eq('DID 개수', res['scan']['dids'], 27)
    c.eq('파싱된 메시지 수', res['scan']['frames'], 27)
    for d in EXPECTED_DIDS:
        c.eq('%s 긍정응답 1건' % d, res['scan']['report'][d]['pos'], 1)

    n = res['scan']['nums']
    c.close('44AC Soot 측정 (g)', n['soot'], 16.0)
    c.close('44C1 Soot 시뮬 (g)', n['sim'], 29.4)
    c.close('44BD Oil Ash (g)', n['ash'], 9.2164, 0.0005)
    c.close('44F8 차압 (hPa)', n['dp'], 4.99)
    c.close('4347 배기온 전촉매 (°C)', n['tCat'], 90.8)
    c.close('434A 배기온 전DPF (°C)', n['tDpf'], 95.2)
    c.close('44BF 재생 후 (km)', n['since'], 168.482, 0.0005)
    c.close('44C7 평균 재생 주기 (km)', n['cycle'], 236)
    c.close('44B8 누적 성공 재생 (회)', n['count'], 205)
    c.close('43C1 전압 (V)', n['volt'], 14.472, 0.0005)
    c.close('43C2 SoC (%)', n['soc'], 64)
    c.close('5899 SoH (%)', n['soh'], 77)
    c.close('5868 배터리 온도 (°C)', n['temp'], 18)
    c.close('427F 회전수 (rpm)', n['rpm'], 776.93, 0.01)
    c.close('4C17 차속 (km/h)', n['speed'], 0)
    c.close('4619 냉각수 (°C)', n['cool'], 49.9, 0.05)
    c.close('42BF 오일 (°C)', n['oil'], 45.9, 0.05)
    c.close('50A6 외기 (°C)', n['ambient'], 12.5, 0.05)
    c.close('46B1 주행거리 (km)', n['odo'], 48029)

    m = res['scan']['model']
    print('== 2. 화면에 찍히는 문자열 ==')
    c.eq('dpf.sootText', m['dpf']['sootText'], '16.0')
    c.eq('dpf.simText', m['dpf']['simText'], '29.4')
    c.eq('dpf.ashText', m['dpf']['ashText'], '9.22')
    c.eq('dpf.dpText', m['dpf']['dpText'], '4.99')
    c.eq('dpf.tCatText', m['dpf']['tCatText'], '90.8')
    c.eq('dpf.tDpfText', m['dpf']['tDpfText'], '95.2')
    c.eq('dpf.sinceText', m['dpf']['sinceText'], '168.5')
    c.eq('dpf.cycleText', m['dpf']['cycleText'], '236')
    c.eq('dpf.countText', m['dpf']['countText'], '205')
    c.eq('dpf.regenText', m['dpf']['regenText'], '요청 없음 · 중단 없음 · 금지 아님')
    c.eq('dpf 배지', m['dpf']['state']['label'], '재생 임박')
    c.eq('dpf 배지 색', m['dpf']['state']['cls'], 'bad')
    c.eq('dpf 배지 기준', m['dpf']['state']['from'], '시뮬')
    c.eq('dpf 측정 배지', m['dpf']['sootState']['label'], '여유')
    c.eq('dpf 차이 표기', m['dpf']['gapText'], '13.4')
    c.eq('bat.voltText', m['battery']['voltText'], '14.47')
    c.eq('bat.socText', m['battery']['socText'], '64')
    c.eq('bat.sohText', m['battery']['sohText'], '77')
    c.eq('bat.sohReference (589A=0)', m['battery']['sohReference'], True)
    c.eq('bat.tempText', m['battery']['tempText'], '18')
    c.eq('bat.capText', m['battery']['capText'], '90 Ah · AGM')
    c.eq('bat.capSub', m['battery']['capSub'], '측정 90 Ah · AGM 품질 100% · 오장착 없음')
    c.eq('bat.swapText', m['battery']['swapText'], '교체 0회')
    c.eq('bat.swapSub', m['battery']['swapSub'], '설치 시점 7,584일 · 0 km')
    c.eq('bat.resText', m['battery']['resText'], '4.48')
    c.eq('bat.resSub', m['battery']['resSub'], '초기 2.61 mΩ')
    c.eq('bat.quietText', m['battery']['quietText'], '24')
    c.eq('bat.quietSub', m['battery']['quietSub'], '최근 6회 24~26 mA')
    c.eq('eng.rpmText', m['engine']['rpmText'], '777')
    c.eq('eng.speedText', m['engine']['speedText'], '0')
    c.eq('eng.coolText', m['engine']['coolText'], '49.9')
    c.eq('eng.oilText', m['engine']['oilText'], '45.9')
    c.eq('eng.ambientText', m['engine']['ambientText'], '12.5')
    c.eq('eng.odoText', m['engine']['odoText'], '48,029')
    c.eq('eng 상태(정지)', m['engine']['speedState']['label'], '정지')

    print('== 3. 복합블록 필드 ==')
    b = res['blocks']
    c.eq('40A9 길이 9', res['scan']['lengths']['40A9'], 9)
    c.eq('40A9 코딩 용량/타입', [b['a9']['codedAh'], b['a9']['codedType']], [90, 2])
    c.eq('40A9 측정 용량', b['a9']['measuredAh'], 90)
    c.eq('40A9 AGM 품질', b['a9']['agmQ'], 100)
    c.eq('40AA 교체 횟수', b['aa']['count'], 0)
    c.eq('40AA 마지막 설치 일수', b['aa']['daysLast'], 7584)
    c.close('40AB 초기 저항', round(b['ab']['initial'], 3), 2.608, 0.001)
    c.close('40AB 현재 저항', round(b['ab']['current'], 3), 4.482, 0.001)
    c.eq('40AB 이력 5개', b['ab']['history'], [3.8, 3.8, 4.0, 3.9, 3.5])
    c.eq('40AE 최근 암전류', b['ae']['latest'], 24)
    c.eq('40AE 최근 6회', b['ae']['list'], [24, 24, 26, 26, 26, 24])

    print('== 4. NRC · 에코 검증 ==')
    c.eq('NRC 긍정응답 없음', res['nrc']['pos'], 0)
    c.eq('NRC 기록', res['nrc']['neg'], 1)
    c.eq('NRC 코드 0x31', res['nrc']['code'], 0x31)
    c.eq('에코 불일치 → 데이터 없음', res['echo']['pos'], 0)
    c.eq('에코 불일치 → echoMiss 1', res['echo']['echoMiss'], 1)

    print('== 5. 다중프레임 꼬리 오염 방지 ==')
    c.eq('메시지 1건', res['tail']['msgs'], 1)
    c.eq('선언 길이(9바이트)만 채택', res['tail']['len'], 9)
    c.eq('꼬리 02EF0C30 미포함', res['tail']['hex'], '00A000A000A000A000')

    print('== 6. 검댕 배지 경계 ==')
    c.eq('soot 경계', res['soot'], ['—', '여유', '보통', '보통', '재생 임박', '재생 임박'])

    print('== 7. 값이 없을 때 ==')
    e = res['empty']
    c.eq('빈 soot', e['soot'], '—')
    c.eq('빈 volt', e['volt'], '—')
    c.eq('빈 cap', e['cap'], '—')
    c.eq('빈 regen', e['regen'], '—')
    c.eq('빈 배지', e['badge'], '—')
    c.eq('빈 sohReference', e['sohBadge'], None)

    print('\n통과 %d · 실패 %d' % (c.pass_, c.fail))
    if c.fail:
        print('테스트 실패')
        return 1
    print('모든 대시보드 수식이 기대값과 일치합니다.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
