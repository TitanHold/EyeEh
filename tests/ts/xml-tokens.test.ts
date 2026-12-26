import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { MAX_FEED_XML_CHARS, XmlPolicyError, parseFeedXml } from "../../src/xml-tokens.ts";

describe("parseFeedXml (linear-time non-DTD XML token parser)", () => {
  it("parses Atom 1.0 entries, prefers alternate links, skips author/source, and respects entry cap", () => {
    const xml = `<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <entry>
        <id>inc-1</id>
        <title>API &amp; Auth latency</title>
        <author><name>Ignore Me</name><title>Not Entry Title</title></author>
        <source><id>src-1</id><title>Not Entry Title</title></source>
        <link rel="self" href="https://status.example.com/self/1"/>
        <link rel="alternate" href="https://status.example.com/incidents/1"/>
        <updated>2026-12-20T04:00:00Z</updated>
        <summary type="html">&lt;b&gt;Investigating&lt;/b&gt; elevated errors</summary>
      </entry>
      <entry>
        <id>inc-2</id>
        <title>Second incident</title>
        <published>2026-12-20T03:00:00Z</published>
        <content><![CDATA[<p>CDATA body</p>]]></content>
      </entry>
    </feed>`;

    const feed = parseFeedXml(xml, 1);
    assert.equal(feed.format, "atom");
    assert.equal(feed.entries.length, 1);
    assert.equal(feed.entries[0].id, "inc-1");
    assert.equal(feed.entries[0].title, "API & Auth latency");
    assert.equal(feed.entries[0].link, "https://status.example.com/incidents/1");
    assert.equal(feed.entries[0].updated, "2026-12-20T04:00:00Z");
    assert.equal(feed.entries[0].summary, "<b>Investigating</b> elevated errors");

    const all = parseFeedXml(xml);
    assert.equal(all.entries.length, 2);
    assert.equal(all.entries[1].summary, "<p>CDATA body</p>");
    assert.equal(all.entries[1].updated, "2026-12-20T03:00:00Z");
  });

  it("rejects DTD/ENTITY declarations, oversized payloads, and unterminated constructs", () => {
    assert.throws(
      () => parseFeedXml('<!DOCTYPE rss SYSTEM "https://evil.example/x.dtd"><rss/>'),
      (err: unknown) => err instanceof XmlPolicyError && err.code === "DTD_FORBIDDEN",
    );
    assert.throws(
      () => parseFeedXml('<!ENTITY xxe "boom"><rss/>'),
      (err: unknown) => err instanceof XmlPolicyError && err.code === "DTD_FORBIDDEN",
    );
    assert.throws(
      () => parseFeedXml("a".repeat(MAX_FEED_XML_CHARS + 1)),
      (err: unknown) => err instanceof XmlPolicyError && err.code === "FEED_TOO_LARGE",
    );
    assert.throws(
      () => parseFeedXml("<rss><channel><item><title><![CDATA[unterminated"),
      (err: unknown) => err instanceof XmlPolicyError && err.code === "MALFORMED_XML",
    );
    assert.throws(
      () => parseFeedXml("<rss><!-- unterminated"),
      (err: unknown) => err instanceof XmlPolicyError && err.code === "MALFORMED_XML",
    );
    assert.throws(
      () => parseFeedXml("<?xml version='1.0'"),
      (err: unknown) => err instanceof XmlPolicyError && err.code === "MALFORMED_XML",
    );
  });

  it("handles adversarial unclosed tags, quotes, and angle-brackets in linear time without DoS", () => {
    const validPrefix =
      "<rss><channel><item><id>ok-1</id><title>Valid entry</title>" +
      "<description>Still parsed before EOF</description></item>";
    const cases: Array<[string, string]> = [
      ["unclosed-quote-200KB", '<a x="'.repeat(34_000)],
      ["unclosed-tag-200KB", "<a x=y ".repeat(29_000)],
      ["unclosed-tag-quoted-200KB", '<a x=""'.repeat(29_000)],
      ["angle-space-200KB", "< ".repeat(100_000)],
      ["angle-bang-200KB", "<! ".repeat(66_000)],
      ["angle-slash-200KB", "</ ".repeat(66_000)],
      ["angle-empty-200KB", "<".repeat(200_000)],
      ["valid-then-unclosed-quote", validPrefix + '<a x="'.repeat(10_000)],
    ];

    for (const [label, payload] of cases) {
      const start = performance.now();
      const parsed = parseFeedXml(payload);
      const elapsedMs = performance.now() - start;
      assert.ok(
        elapsedMs < 100,
        `${label} took ${elapsedMs.toFixed(2)}ms (expected linear-time < 100ms)`,
      );
      if (label === "valid-then-unclosed-quote") {
        assert.equal(parsed.entries.length, 1);
        assert.equal(parsed.entries[0].id, "ok-1");
      }
    }
  });

  it("handles void HTML tags inside fields without swallowing </entry> or corrupting <link rel=self>", () => {
    const atom = `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>entry-1</id>
    <title>Alert<br>One</title>
    <link rel="self" href="https://status.example/self/1">   ignored text  </link>
    <link rel="alternate" href="https://status.example/1"/>
    <summary>Line A<br>Line B<hr>Line C</summary>
    <updated>2026-12-20T00:00:00Z</updated>
  </entry>
  <entry>
    <id>entry-2</id>
    <title>Alert Two</title>
    <link rel="self" href="https://status.example/self/2">   should not append  </link>
    <summary>Second item intact</summary>
    <updated>2026-12-20T01:00:00Z</updated>
  </entry>
</feed>`;
    const parsed = parseFeedXml(atom);
    assert.equal(parsed.entries.length, 2);
    assert.equal(parsed.entries[0].id, "entry-1");
    assert.equal(parsed.entries[0].link, "https://status.example/1");
    assert.equal(parsed.entries[1].id, "entry-2");
    assert.equal(parsed.entries[1].link, "https://status.example/self/2");
    assert.equal(parsed.entries[1].summary, "Second item intact");
  });
});
