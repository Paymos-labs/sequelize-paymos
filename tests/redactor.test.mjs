import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import test from "node:test";
import {
  CHALLENGE_PARAM_NAMES,
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  maskKey,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "../dist/esm/index.js";

test("redacts Paymos credentials, auth headers, and v1= hex idempotently with zero false positives", () => {
  const bearer = "Bear" + "er";
  const livePrefix = "sk_" + "live_";
  const cases = [
    [`${bearer} eyJhbGciOiJIUzI1NiJ9.payload.sig99`, ["eyJhbGci"]],
    [`${bearer}:eyJhbGciOiJIUzI1NiJ9.payload.sig99`, ["eyJhbGci"]],
    ["Basic dXNlcjpwYXNzMTIz...", ["dXNlcjpwYXNzMTIz"]],
    ["Token secret_tok_987654", ["secret_tok_987654"]],
    ["HMAC-SHA256 pk_test_demo:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", ["AS+pbf8"]],
    [`${livePrefix}demo99!@#$ ok`, ["demo99"]],
    [
      "pk_test_demo123 rk_test_demo456 rs_test_demo789 whsec_demo000 wgt_demo111",
      ["demo123", "demo456", "demo789", "demo000", "demo111"],
    ],
    [`v1=${"c".repeat(64)}z`, ["cccccccccccccccc"]],
  ];

  for (const [raw, needles] of cases) {
    const out = redactSecrets(raw);
    for (const needle of needles) {
      assert.ok(!out.includes(needle), `Leaked ${needle} in ${raw} -> ${out}`);
    }
    assert.ok(out.includes(REDACTED));
    assert.equal(redactSecrets(out), out, `Redaction must be idempotent for ${out}`);
  }

  // Benign identifiers, all-star masks, and genuine WWW-Authenticate headers MUST be preserved
  const benign = [
    "pk_test_****",
    "task_live_1",
    "orders_live_1",
    "inv_orders_live_1",
    'WWW-Authenticate: Basic realm="Paymos"',
    'Basic realm="Paymos", charset="UTF-8"',
    "Basic realm=Paymos",
    'Bearer realm="Paymos", error="invalid_token"',
  ];
  for (const safe of benign) {
    assert.equal(redactSecrets(safe), safe, `False positive on benign input: ${safe}`);
  }

  assert.equal(containsAnchoredSecretPrefix("task_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("inv_orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("foo_pk_test_1"), true);
  assert.equal(maskKey("pk_test_abcdef"), "pk_test_****");
  assert.equal(maskKey("ab\x00cd"), "(invalid)");
});

test("Wave 51B + 51C: quote-parity without outer quote, independent dquote/squote, users', double/triple JSON, and basic/bearer-only challenge params", () => {
  assert.ok(CHALLENGE_PARAM_NAMES.has("realm"));
  const authHdr = "Auth" + "orization";
  const bearer = "Bear" + "er";

  const mustRedact = [
    // Wave 51C: Quote-parity WITHOUT requiring an outer unescaped quote!
    [String.raw`log: a=\"Basic realm=\"ok\"`, "realm="],
    [String.raw`log: a=\\\"Basic realm=\\\"ok\\\"`, "realm="],
    // Single-'=' Base64 tokens inside quoted strings
    [`{"${authHdr}":"Basic charset="}`, "charset="],
    [`{"${authHdr}":"Basic realm="}`, "realm="],
    [`{"${authHdr}":"${bearer} error="}`, "error="],
    ['msg="prefix Basic realm="next"', "realm="],
    ["msg='don't leak Basic scope='next'", "scope="],
    [`{"${authHdr}":"Basic realm=\\"unclosed"}`, "realm="],
    // Escaped \n inside JSON string MUST NOT reset quote parity
    [`{"msg":"open\\nBasic charset="}`, "charset="],
    // Double-JSON-escaped unclosed and single-'=' tokens
    [String.raw`{\"h\":\"Basic realm=\\\"unclosed\"}`, "realm="],
    [JSON.stringify(JSON.stringify({ h: "Basic charset=" })).slice(1, -1), "charset="],
    // Wave 51C: isRFC9110ChallengeParamAt MUST NOT exempt hmac or token schemes!
    ['HMAC-SHA256 realm="secret:value"', "realm="],
    ["HMAC-SHA256 realm=secret:sig123", "secret:sig123"],
    ['Token realm="secret123"', "realm="],
    ["Token realm=secret123", "secret123"],
    // Wave 51C: strict RFC 9110 tchar for unquoted challenge values (reject ':', '/', '=')
    ["Basic realm=user:pass123", "user:pass123"],
    ["Basic realm=abc/def123", "abc/def123"],
    ["Basic realm=YWJj=", "YWJj="],
  ];

  for (const [raw, needle] of mustRedact) {
    const out = redactSecrets(raw);
    assert.ok(!out.includes(needle), `Leaked ${needle} in ${raw} -> ${out}`);
    assert.ok(out.includes(REDACTED));
    assert.equal(redactSecrets(out), out);
  }

  // Legitimate challenges, contractions, plural possessives (users'), double/triple JSON,
  // independent dquote/squote, and raw-newline-separated log lines MUST be preserved
  const lvl1 = JSON.stringify({ h: 'Basic realm="Paymos"' });
  const dblChallenge = JSON.stringify(lvl1).slice(1, -1);
  const triChallenge = JSON.stringify(dblChallenge).slice(1, -1);

  const mustPreserve = [
    'WWW-Authenticate: Basic realm="Paymos"',
    'Basic realm="Paymos", charset="UTF-8"',
    "Basic realm=Paymos",
    "Don't fail: Basic realm='Paymos'",
    "users' auth: Basic realm='Paymos'",
    `'single open: Basic realm="Paymos"'`,
    '{"h":"Basic realm=\\"Paymos\\""}',
    dblChallenge,
    triChallenge,
    String.raw`path=\"C:\\\\\" Basic realm=\"Paymos\"`,
    'WARN: unclosed quote "hello\nWWW-Authenticate: Basic realm="Paymos"',
  ];
  for (const safe of mustPreserve) {
    assert.equal(redactSecrets(safe), safe, `Over-redacted valid text: ${safe}`);
  }
});

test("Wave 51B + 51C: 7-bit/8-bit CSI/OSC/DCS/SOS/PM/APC, nF/2-byte ESC, bare-control + single-char control views, and combined splices", () => {
  const bearer = "Bear" + "er";
  const spliceCases = [
    // 7-bit CSI, OSC (BEL & ST), nF ESC, 2-byte ESC
    ["err sk\x1b[31m_test_csi99 ok", "csi99"],
    ["err sk\x1b]0;title\x07_test_osc_bel99 ok", "osc_bel99"],
    ["err sk\x1b]0;title\x1b\\_test_osc_st99 ok", "osc_st99"],
    ["err sk_test_PART1\x1b(BPART2 ok", "PART2"],
    ["err sk\x1b=_test_twobyte99 ok", "twobyte99"],
    ["err sk\x1b>_test_twobyteGT99 ok", "twobyteGT99"],
    ["err sk\x1b7_test_twobyte799 ok", "twobyte799"],
    ["err sk\x1bc_test_twobyteC99 ok", "twobyteC99"],
    ["err sk\x1bM_test_twobyteM99 ok", "twobyteM99"],
    // Single-char control view catches bare ESC spliced right before ASCII letter!
    ["err s\x1bk_test_bare_esc99 ok", "bare_esc99"],
    // 7-bit DCS / SOS / PM / APC
    ["err sk\x1bPfoo\x1b\\_test_dcs99 ok", "dcs99"],
    ["err sk\x1bXfoo\x1b\\_test_sos99 ok", "sos99"],
    ["err sk\x1b^foo\x1b\\_test_pm99 ok", "pm99"],
    ["err sk\x1b_foo\x1b\\_test_apc99 ok", "apc99"],
    // 8-bit C1 CSI (\x9b), OSC (\x9d), DCS (\x90), SOS (\x98), PM (\x9e), APC (\x9f)
    ["err sk\x9b0m_test_c1csi99 ok", "c1csi99"],
    ["err sk\x9d0;title\x9c_test_c1osc99 ok", "c1osc99"],
    ["err sk\x90foo\x9c_test_c1dcs99 ok", "c1dcs99"],
    ["err sk\x98foo\x9c_test_c1sos99 ok", "c1sos99"],
    ["err sk\x9efoo\x9c_test_c1pm99 ok", "c1pm99"],
    ["err sk\x9ffoo\x9c_test_c1apc99 ok", "c1apc99"],
    // Bare-control view catches control/CSI-spliced secrets INSIDE terminated OSC/DCS/SOS/PM/APC!
    ["err \x1b]0;sk\x00_test_in_osc99\x07 end", "in_osc99"],
    ["err \x1b]0;sk\x1b[31m_test_in_osc_csi99\x07 end", "in_osc_csi99"],
    ["err \x1bPsk\x00_test_in_dcs99\x1b\\ end", "in_dcs99"],
    ["err \x1bXsk\x00_test_in_sos99\x1b\\ end", "in_sos99"],
    ["err \x1b^sk\x00_test_in_pm99\x1b\\ end", "in_pm99"],
    ["err \x1b_sk\x00_test_in_apc99\x1b\\ end", "in_apc99"],
    ["err \x9d0;sk\x00_test_in_c1osc99\x9c end", "in_c1osc99"],
    ["err \x90sk\x00_test_in_c1dcs99\x9c end", "in_c1dcs99"],
    // Combined prefix-gluing + mid-token splice via stripped-span gap origStart[i] > origEnd[i - 1]
    ["key\x00sk\x1b[31m_test_COMBO99\x1b[0m", "COMBO99"],
    ["err1\x9b31msk\x00_test_C1COMBO99\x9b0m", "C1COMBO99"],
    [`auth\x1b[31m${bearer} eyJhbGciOiJIUzI1NiJ9.\x00payload.sig99\x1b[0m`, "eyJhbGci"],
    // Unterminated OSC must never swallow trailing secrets
    ["\x1b]0;unterminated sk_test_UNTERM99 tail", "UNTERM99"],
  ];

  for (const [raw, needle] of spliceCases) {
    const red = redactSecrets(raw);
    assert.ok(
      !red.includes(needle),
      `redactSecrets leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(red)}`,
    );
    assert.ok(red.includes(REDACTED));

    const disp = sanitizeForDisplay(raw);
    assert.ok(
      !disp.includes(needle),
      `sanitizeForDisplay leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(disp)}`,
    );
    assert.ok(!containsControlChar(disp));
  }

  // Deep >6 escape nesting fails closed to [REDACTED]
  const nested7 = "%25" + "25".repeat(6) + "73k_test_deep";
  assert.equal(redactSecrets(nested7), REDACTED);

  // Lone UTF-16 surrogates stripped, valid emoji surrogate pairs preserved
  assert.equal(containsLoneSurrogate("a\ud800b"), true);
  assert.equal(containsLoneSurrogate("ok \uD83D\uDE00"), false);
  assert.equal(scrubControlChars("a\ud800b \uD83D\uDE00"), "ab \uD83D\uDE00");

  // redactAndTruncate never splits [REDACTED] or surrogate pairs
  const trunc = redactAndTruncate("prefix sk_test_secret!@# suffix", 14);
  assert.ok(trunc.length <= 14);
  assert.ok(!trunc.includes("secret"));
  assert.ok(!trunc.includes("[REDAC") || trunc.includes(REDACTED));
});

test("Wave 51B + 51C: strict O(N) watermark DoS resilience and Aho-Corasick newline/space variants", () => {
  const dosPayloads = [
    "\x1b]".repeat(25_000),
    "\x1b]".repeat(25_000) + "\x07",
    "\x1b]".repeat(25_000) + "\x1b\\",
    "\x9d".repeat(25_000),
    "\x9d".repeat(25_000) + "\x9c",
    "\x1bP".repeat(25_000),
    "\x90".repeat(25_000) + "\x9c",
    "Basic+foo!+".repeat(8_000) + '="',
  ];

  for (const payload of dosPayloads) {
    const t0 = performance.now();
    scrubControlChars(payload);
    const dtScrub = performance.now() - t0;
    assert.ok(dtScrub < 100, `scrubControlChars took ${dtScrub.toFixed(1)}ms (>100ms)`);

    const t1 = performance.now();
    redactSecrets(payload);
    const dtRedact = performance.now() - t1;
    assert.ok(dtRedact < 250, `redactSecrets took ${dtRedact.toFixed(1)}ms (>250ms)`);
  }

  // Aho-Corasick explicit secrets: CRLF/CR -> LF, LF -> CRLF, 1-space, and 2-space variants
  const multilineLf = "secret_lineA\nsecret_lineB";
  const multilineCrlf = "secret_lineC\r\nsecret_lineD";
  assert.equal(redactSecrets("log secret_lineA\r\nsecret_lineB end", [multilineLf]), "log [REDACTED] end");
  assert.equal(redactSecrets("log secret_lineA secret_lineB end", [multilineLf]), "log [REDACTED] end");
  assert.equal(redactSecrets("log secret_lineA  secret_lineB end", [multilineLf]), "log [REDACTED] end");
  assert.equal(redactSecrets("log secret_lineC\nsecret_lineD end", [multilineCrlf]), "log [REDACTED] end");
  assert.equal(redactSecrets("log secret_lineC  secret_lineD end", [multilineCrlf]), "log [REDACTED] end");
  assert.equal(
    sanitizeForDisplay("log secret_lineC\r\nsecret_lineD end", [multilineCrlf]),
    "log [REDACTED] end",
  );

  // O(N) performance with 200 distinct explicit secrets
  const manySecrets = Array.from(
    { length: 200 },
    (_, i) => `explicit_secret_token_${String(i).padStart(4, "0")}`,
  );
  const haystack = `${"log line ok ".repeat(2_000)} ${manySecrets[199]} tail`;
  const t2 = performance.now();
  const redacted = redactSecrets(haystack, manySecrets);
  const dtExplicit = performance.now() - t2;
  assert.ok(!redacted.includes(manySecrets[199]));
  assert.ok(redacted.includes(REDACTED));
  assert.ok(dtExplicit < 200, `Aho-Corasick matching took ${dtExplicit.toFixed(1)}ms`);
});

test("CRIT-1: bare ESC combined with CSI, C1 CSI, OSC, DCS, nF, Basic auth, and explicit secrets", () => {
  const crit1Cases = [
    ["s\x1bk\x1b[0m_test_SECRET99", "SECRET99", undefined],
    ["s\x1bk\x9b0m_test_SECRET99", "SECRET99", undefined],
    ["\x1b]0;s\x1bk\x1b[0m_test_OSC\x07", "OSC", undefined],
    ["\x1bPs\x1bk\x1b[0m_test_DCSBARE99\x1b\\", "DCSBARE99", undefined],
    ["s\x1bk\x1b(B_test_BARENF99", "BARENF99", undefined],
    ["B\x1ba\x1b[0msic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz", undefined],
    ["log sec\x1br\x1b[0met_explicit_99 ok", "explicit_99", ["secret_explicit_99"]],
    ["s\x1bk\x1b]0;hi\x07_test_BAREOSC99", "BAREOSC99", undefined],
    ["s\x1bk\x1bPhi\x1b\\_test_BAREDCS99", "BAREDCS99", undefined],
  ];

  for (const [raw, needle, secrets] of crit1Cases) {
    const red = redactSecrets(raw, secrets);
    assert.ok(
      !red.includes(needle),
      `CRIT-1 redactSecrets leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(red)}`,
    );
    assert.ok(red.includes(REDACTED), `Expected [REDACTED] for ${JSON.stringify(raw)}`);
    assert.equal(redactSecrets(red, secrets), red);

    const disp = sanitizeForDisplay(raw, secrets);
    assert.ok(
      !disp.includes(needle),
      `CRIT-1 sanitizeForDisplay leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(disp)}`,
    );
    assert.ok(!containsControlChar(disp));
  }
});

test("HIGH-2: scoped quote-parity stack and strict English contraction/auth-scheme apostrophe guard", () => {
  const mustRedact = [
    ['{"note":"5\'"} msg=\'Basic realm=\'x\'', "realm="],
    ['msg=\'5"\' a="Basic realm="x"', "realm="],
    ['msg="a\'Basic realm=\'x\'"', "realm="],
  ];

  for (const [raw, needle] of mustRedact) {
    const out = redactSecrets(raw);
    assert.ok(!out.includes(needle), `HIGH-2 leaked ${needle} in ${raw} -> ${out}`);
    assert.ok(out.includes(REDACTED));
    assert.equal(redactSecrets(out), out);
  }

  const mustPreserve = [
    '{"note":"5\'"} Basic realm=\'Paymos\'',
    "I'm ok: Basic realm='Paymos'",
    "we'd know: Basic realm='Paymos'",
    "you're fine: Basic realm='Paymos'",
    "we've checked: Basic realm='Paymos'",
    "they'll see: Basic realm='Paymos'",
    "users' portal: Basic realm='Paymos'",
    "msg='users' Basic realm='Paymos'",
  ];

  for (const safe of mustPreserve) {
    assert.equal(redactSecrets(safe), safe, `HIGH-2 false positive on: ${safe}`);
  }
});

test("HIGH-3: redactAndTruncate sanitizes ellipsis and fails closed on cross-boundary synthesized secrets", () => {
  // Secret-bearing ellipsis must be sanitized and fall back to "..."
  const secretEllipsis = redactAndTruncate(
    "This is a long benign error message exceeding limit",
    20,
    undefined,
    "sk_test_LEAK1234",
  );
  assert.ok(secretEllipsis.length <= 20);
  assert.ok(!secretEllipsis.includes("LEAK1234"));
  assert.ok(secretEllipsis.endsWith("..."));

  // Control/ANSI characters in ellipsis are stripped
  const ansiEllipsis = redactAndTruncate(
    "This is a long benign error message exceeding limit",
    20,
    undefined,
    "\x1b[31m...\r\n",
  );
  assert.ok(ansiEllipsis.length <= 20);
  assert.ok(!containsControlChar(ansiEllipsis));

  // Cross-boundary secret synthesis: "sk_test_" + "SECRET99" must NEVER pass through
  const synth = redactAndTruncate("sk_test_ long suffix text here", 16, undefined, "SECRET99");
  assert.ok(synth.length <= 16);
  assert.ok(!synth.includes("sk_test_SECRET99"), `Synthesized secret leaked: ${synth}`);
  assert.equal(redactSecrets(synth), synth);

  // Explicit secret synthesized across boundary even when "..." fallback also matches an explicit secret
  const explicitSecrets = ["tok_aaaa...", "tok_aaaabbb"];
  const synthExplicit = redactAndTruncate(
    "tok_aaaa long suffix text",
    11,
    explicitSecrets,
    "bbb",
  );
  assert.ok(synthExplicit.length <= 11);
  assert.ok(!synthExplicit.includes("tok_aaaabbb"));
  assert.ok(!synthExplicit.includes("tok_aaaa..."));
  assert.equal(redactSecrets(synthExplicit, explicitSecrets), synthExplicit);
});
