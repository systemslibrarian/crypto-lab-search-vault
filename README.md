# Search Vault

**Single-keyword SSE · OXT conjunctions · public-key and fuzzy search · multi-user collusion**

Executable searchable encryption across five query models: a symmetric encrypted index whose access pattern enables inference attacks, a bounded OXT conjunction whose cross-tokens change the leakage, public-key searchable tags whose exposed trapdoor enables offline keyword guessing, a gram-based fuzzy index whose typo recovery exposes query-neighborhood overlap, and a multi-writer/multi-reader construction whose iterative-testing trace enables collusion.

**Live demo:** https://systemslibrarian.github.io/crypto-lab-search-vault/

---

## What It Is

An encrypted inverted index, built and searched in your browser, plus published attacks that turn its leakage back into queries. A bounded two-keyword OXT extension compares one structured conjunction with two independent SSE searches. A focused PEKS extension separates public sender, recipient, and server roles with real BLS12-381 pairings. A fuzzy-search lesson compares exact SSE with a deletion-gram candidate index and makes added similarity leakage executable. The final lesson separates writers from readers, propagates one colluding reader’s known label through a real pairing-based iterative-testing transcript, and compares that leak with a bounded two-server split. In the **Challenge**, students write their own attack in Python and measure how often it recovers every searched keyword.

The scheme is a single-keyword SSE construction in the Song–Wagner–Perrig (2000) / Curtmola–Garay–Kamara–Ostrovsky (SSE-1, 2006) style, with real primitives throughout:

| Value | Derivation | Primitive |
| --- | --- | --- |
| search token `t_w` | `HMAC(K_prf, D("token") ‖ frame(w))` | HMAC-SHA-256 (RFC 2104 / FIPS 198-1) |
| posting key `k_w` | `HMAC(K_enc, D("posting-key") ‖ frame(w))` | HMAC-SHA-256 |
| index address `addr_i` | `HMAC(t_w, D("address") ‖ frame(U32BE(i)))` | HMAC-SHA-256 |
| posting value | `AES-256-GCM(k_w, docId)`, AAD = `addr_i` | AES-256-GCM (NIST SP 800-38D) |
| document body | `AES-256-GCM(k_d, UTF8(title ‖ LF ‖ body))` | AES-256-GCM |

`D(s)` encodes `crypto-lab/search-vault/v1/` followed by `s` as UTF-8. `frame(x)` prepends the byte length `U32BE(len(x))` to `x`. `U32BE` is a four-byte unsigned big-endian encoding. Keywords `w` are UTF-8 bytes after trimming and lowercasing. The document key is `HMAC(K_doc, D("doc-key") ‖ frame(UTF8(docId)))`, and posting plaintexts use UTF-8 document IDs. Each sealed value stores the 12-byte IV followed by the ciphertext and 16-byte tag. The posting address is stored separately and supplied as associated data.

The SSE primitives run through WebCrypto. Keys are generated per session with `crypto.getRandomValues`, held in memory, and never persisted or transmitted.

In the two-keyword exercise, the search field lists the available vocabulary. After a rejected query, an edit updates the field's diagnosis until both terms are valid. Run the comparison to produce evidence for the corrected query.

**The conjunctive extension.** Exhibit 7 accepts exactly two distinct indexed keywords joined by `AND`. In isolated state, the naïve route issues two real existing-SSE queries and intersects both complete posting lists at the client. The bounded OXT route chooses the lower-frequency term `s` from client-only corpus knowledge (ASCII order breaks ties), walks only its flat addressed TSet, and tests the other term `x` against a sorted exact XSet of canonical RFC 9496 ristretto255 encodings:

```text
XSet(w,id) = [F_X(w) F_I(id)]B
y(s,c,id)  = F_I(id) / F_Z(s,c) mod l
xtoken(c)   = [F_Z(s,c) F_X(x)]B
[y]xtoken   = [F_I(id) F_X(x)]B
```

Five independent OXT-only keys feed length-framed HMAC-SHA-256 labels, HMAC-SHA-512-to-nonzero-scalar derivation, and AES-256-GCM identifier ciphertexts. TSet scalars use canonical 32-byte little-endian encodings, and every identifier has one fixed UTF-8 byte length so ciphertext length does not distinguish document identifiers. Each keyword list is CSPRNG-shuffled before its one-based counters are bound; all 55 TSet rows are shuffled again before server insertion so setup order does not expose list boundaries. XSet membership is exact, not a Bloom filter. This is a static two-term teaching adapter, not the original paper’s optimized TSet and not a transfer of its complete proof. RFC 9496 specifies the group encoding and operations; decisional Diffie–Hellman hardness is a separate explicit assumption.

**The public-key extension.** Exhibit 8 implements an algebra-preserving Type-3 BLS12-381 adaptation of Boneh–Di Crescenzo–Ostrovsky–Persiano PEKS (EUROCRYPT 2004). With `e : G1 × G2 → GT`, the recipient chooses `x` and publishes `X = xP2`. A sender with only `X` and keyword `w` samples fresh nonzero `r`, stores `A = rP2` and `B = H2(e(H1(w), rX))`, and discards `r`. The recipient issues `T_w = xH1(w)`; the server tests whether `B = H2(e(T_w, A))`. `H1` is RFC 9380 hash-to-BLS12-381-G1 under a PEKS-specific domain, while `H2` is SHA-256 over a domain-separated, length-framed 576-byte noble Fp12 coefficient encoding.

Bilinearity proves executable correctness: `e(xH1(w), rP2) = e(H1(w), rX)`. It does **not** prove that the original symmetric-pairing BDH reduction transfers to this Type-3 adaptation. A precisely stated Type-3 hardness assumption and a separate formal reduction would be required; this lab supplies neither and makes no such security claim. The recipient, sender, server, and attacker are separate objects in one browser tab, not production network or process isolation.

**The fuzzy-search extension.** Exhibit 9 is a bounded adaptation of Li et al., IACR ePrint 2009/593, §§3.4–6 and Algorithm 2. At threshold `d`, every indexed word and query produces the set of relative-order-preserving subsequences obtained by deleting from zero through `d` characters. HMAC-SHA-256 turns each gram into a deterministic 32-byte trapdoor; every keyword–gram association carries an independently randomized AES-256-GCM payload bound to that trapdoor as associated data. The honest-but-curious server performs exact trapdoor lookups and returns encrypted candidate rows. Only the client decrypts candidate keywords, computes unit-cost Levenshtein distance, and requests documents for candidates within the threshold.

The three threshold rows are separately built alternatives, not storage that a deployment should sum. The lesson reports candidate-keyword false-positive/false-negative rates before filtering against a separately computed plaintext oracle; the two final-document columns are an oracle consistency check rather than a measured rate, because the lesson refuses to render a filtered answer that disagrees with the corpus oracle, so they can only read zero. The default `asudit` query at `d=1` recovers `audit`; at `d=2`, `lawsuit` also collides at the gram layer but its measured distance is 3, so the client filters it before requesting documents. This exact-map adapter is not the paper’s symbol trie, LSH, ranked or semantic search, or a reproduction of the paper’s deployment performance.

**The multi-user extension.** Exhibit 10 follows Van Rompay–Molva–Önen’s PoPETs 2017 keyword-access-pattern attack and the role split in their SCC 2018 MUSE construction. Writer `w` chooses `gamma_w`, reader `r` chooses `rho_r`, the writer stores `I_w(x)=e(H(x),P2^gamma_w)` with the search service, and authorization is `Delta_r,w=(P2^(1/rho_r))^gamma_w`. In the single-server route, `e(H(q)^rho_r,Delta_r,w)=I_w(q)`, so iterative testing reveals the exact matching opaque row. A server colluding with a reader who labels its own `audit` query thereby labels a target reader’s equal query and writer B’s matching row, even though the colluding reader is not authorized for writer B.

The defensive comparison executes the SCC paper’s Query Multiplexer/Data Host separation with fresh query blinding `xi`. QM transforms the blinded trapdoor with real BLS12-381 pairings and makes packed selector queries; DH blinds stored GT values by the same `xi`, builds a zero-sum garbled Bloom filter, evaluates real Paillier homomorphic selection, sanitizes each response with a fresh encryption of zero, encrypts writer ids with AES-256-GCM, and shuffles. QM learns which shuffled responses have zero-XOR shares and therefore result length, but not writer routing; DH knows response routing but lacks the Paillier decryption key and positivity. Combining both views reconstructs the association, so non-collusion is an explicit assumption rather than a hidden claim.

This is a bounded adaptation. It uses three writers, three readers, 128-bit ZGBF shares and a fresh 1024-bit teaching Paillier modulus. The latter is deliberately non-production. Recursive OT, in-line ZGBF, optimized parameters, malicious-party security, revocation, updates, network isolation and the paper’s complete proof are not reproduced. Executable algebraic correctness does not transfer the SCC 2018 proof to this Type-3/browser/Paillier adapter.

**The security model.** The server is *honest but curious*: it follows the protocol and records everything it sees. It receives an HMAC token rather than the plaintext keyword and holds no posting or document decryption key. It still observes the **leakage profile**, which can support keyword inference:

- **search pattern** — tokens are deterministic, so repeat queries are linkable;
- **volume** — how many documents a token matches;
- **access pattern** — which document IDs the server sends in this direct-lookup exercise.
- **fuzzy neighborhood pattern** — deterministic query bundles reveal their size, repeated trapdoors, intersections with prior bundles, matching-row volume, and the final access request.
- **keyword-access pattern in iterative MUSE** — the server sees which encrypted row each query matched, joining equal queries and equal encrypted keywords across readers and writers.

That third item is the subject of the demo. Exhibit 2 also contains a separate dishonest-server integrity exercise: it alters a copy of the real answer after the normal honest-but-curious server computes it, so learners can compare posting authentication with completeness for the retained snapshot. The exercise assumes the client has a trusted current checkpoint to assess freshness. Leakage-abuse attacks (Islam–Kuzu–Kantarcioglu, NDSS 2012; Cash–Grubbs–Perry–Ristenpart, CCS 2015) can infer some query labels from the observed patterns and auxiliary information. The inference can remain ambiguous even with exact statistics, for example when two keywords match the same documents. The [IKK results](https://www.ndss-symposium.org/ndss2012/ndss-2012-programme/access-pattern-disclosure-searchable-encryption-ramification-attack-and-mitigation/) are empirical and depend on the evaluated conditions (Section 9). Both attacks are implemented here and run against the log the page has actually accumulated while you used it.

**Not production crypto — a teaching demo.** The SSE/OXT/fuzzy corpus is deliberately small (24 documents, 14 keywords), fuzzy thresholds are limited to 0–2, the PEKS store has six synthetic tags, and the MUSE graph has three writers and three readers, so every exercise finishes while you watch. The indexes are static and every role is co-located in one page. No JavaScript constant-time, process-isolation, malicious-party, dynamic-update, revocation, active result-soundness/correctness, completeness, freshness, or production Paillier claim is made.

---

## Exhibits

1. **Build the encrypted index** — inspect the vault’s already-computed values for one keyword, from token and posting key through addresses and sealed values. Setup hands the server all 55 shuffled rows. When the server later receives a token, it can regenerate that term’s addresses without the posting decryption key.
2. **Search it — and watch what the server learns** — run a real query and see both ends at once. The client column shows the keyword and the decrypted results; the server column shows the 32 bytes it received, the address walk it performed (`addr_0`, `addr_1`, … until a miss), and the document identifiers it sees when the client requests the encrypted bodies after opening the sealed postings. The log records ordinary searches at the document-fetch step, including empty requests. The separate answer check sends a token and retrieves postings without requesting the document bodies, so the server still sees the request even though the log has no row for it. Searching a keyword that is not indexed shows the miss path. The single-keyword and all-keyword controls take turns. You can edit the draft for the next search while the all-keyword batch finishes, without hiding that batch’s progress. A second integrity exercise then switches among an honest answer, omission of one authentic posting, one fabricated posting, and replay of an older snapshot. The client retains a snapshot id, expected count, and SHA-256 digest of the complete ordered encrypted answer, making visible why AES-GCM authenticity of each returned record is not the same guarantee as completeness or freshness.
3. **What the pattern alone reveals** — three views built from the log and nothing else: a query-frequency histogram (search pattern), a result-set overlap graph (access pattern), and a document co-occurrence matrix. Plus the share of the database that has appeared in some result set.
4. **Break it: turn the access pattern back into queries** — the count baseline illustrates the initial unique-count check from Cash et al. Accurate counts can distinguish a token whose result size has one candidate in the vocabulary. A shared count leaves multiple labels possible. The IKK comparison uses token co-occurrence against auxiliary statistics. The per-token table shows guesses alongside the teaching ground truth. Outcomes depend on the supplied statistics and corpus.
5. **Your turn: you are the server** — you get the tokens, their result sizes, their overlaps, and the same public statistics the attack gets. Assign keywords to tokens by hand, score yourself, then let the machine try the same puzzle.
6. **SSE, ORAM, FHE** — what each hides and what each costs. A timer measures one 50-query SSE batch at a time in your browser. Other vault searches and the separate answer check can invalidate the timing if they overlap. Each direct search makes one probe per posting plus a final miss, even when it returns no matches. Clearing the log retires the previous timing display. The ORAM and FHE columns are qualitative and depend on the construction, parameters and workload. The exhibit has no shared measured baseline.
7. **Two-keyword AND — naïve SSE versus bounded OXT** — execute both routes over the same corpus, inspect the exact tokens, posting sets, stag, cross-tokens, candidate points, match positions, counts and final access request, then run five controlled trace pairs that separate repeated s-term lookup from conditional candidate-point equality. A derived Path ORAM table accounts for fixed-volume protection as encrypted block transfers, not round trips.
8. **Public-key search — and the trapdoor dictionary attack** — generate a recipient key, build randomized tags using only its public key, issue and repeat a recipient trapdoor, scan every tag with public `Test`, and separate search-pattern, volume, and access leakage from an active bounded dictionary attack. Both a recovered target and an honestly worded bounded miss are executable states.
9. **Fuzzy search — typo recovery leaks a neighborhood** — run the existing exact SSE route beside three real deletion-gram indexes, vary `d` from 0 through 2, inspect storage/query/response costs and both candidate and final error rates, then compare exact-token equality with server-visible fuzzy-bundle overlap against three explicitly labelled prior queries.
10. **Multi-user search — known-query collusion versus split trust** — execute reader/writer role and authorization refusals, build an iterative-testing equality graph from real pairing matches, propagate one colluding reader’s `audit` label beyond its permission, then compare QM, DH, reader and combined views from a blinded ZGBF/Paillier run.

Plus a **scope** panel stating what is real, what is scaled down, what this does not prove, and what is deliberately out of scope.

After the exhibits comes the **Challenge**: students do the work of Exhibit 5 with their own Python program.

---

## Challenge: Name Every Search in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-search-vault/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level.

The student is the server. In every game the client searches for each of the 14 keywords once, in a random order. The program receives the server's log (14 tokens and the document ids that each query returned) and exact public numbers: in how many documents each keyword is (its volume), and how many documents contain two keywords (their overlap). It returns one keyword for each token.

**How to win.** No name may be wrong, and every query needs a name. Every result also says how many of the 14 names are right. An error, a wrong return type or a timeout is never a win.

| Program | Right names | Games won |
| --- | --- | --- |
| Compares volumes and overlaps (the worked solution) | 14 of 14 | all |
| Compares only volumes and guesses among equal ones | 5 of 14 on average | 1 in 17,280 |
| Gives the keywords to the tokens in the order of the list (the starter) | 1 of 14 on average | 1 in 14!, about 1 in 87 billion |

Only two keywords have a volume of their own. The other twelve share the volumes 3, 4 and 5 in groups of four, five and three, so there are 4! · 5! · 3! = 17,280 ways to assign them. The overlaps leave exactly one of these assignments. This is the count attack of Cash, Grubbs, Perry and Ristenpart (CCS 2015). Exhibit 4 runs only its first step, the volumes, and compares the overlaps with a different method, the IKK attack.

**New in every game:** the vault keys (and so every token), the document ids, the order of the documents and the order of the searches. The contents of the 24 documents stay the same. The public numbers are exact, which is the best case for the attacker. The lab has no running scheme that hides which documents a query returns, so the Challenge explains this defence but does not run it.

The index, the server, its log and the scoring function are the ones that the exhibits use, in `src/sse/`. The rules of the game are in `src/challenge/keyword-recovery.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `search-vault-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Run only your own or trusted Python files. The native kit runs them with your local account’s permissions. Its source is in [`python/`](python/), with its own [README](python/README.md).

---

## When to Use It

**Use searchable symmetric encryption when:**

- you must search a large encrypted store and per-query cost has to scale with the number of *matches*, not the size of the database;
- the threat you care about is a passive host reading data at rest, or a breach of storage;
- you can tolerate the server learning which records match a query, and you have thought about what that means for your data.

**Do NOT use it when:**

- **the query itself is the secret you must protect against the storage provider.** This is the case the demo exists to make: given background knowledge about your corpus, access patterns can support inference of some query labels. If your queries are sensitive (a journalist's sources, a patient's diagnosis codes), SSE alone is the wrong tool — you want ORAM, or PIR, or to not outsource the index.
- you need conjunctive or ranked search and assume the leakage is unchanged. Review the leakage of the specific query construction. For example, this bounded OXT exchange exposes different observations than two independent exact searches.
- your index changes constantly and you have not chosen a scheme with forward and backward privacy.

This index supports neither insertions nor deletions. Forward privacy limits what a server can infer from an update about its connection to earlier searches. Backward privacy limits what later searches expose about deleted matches. The guarantees depend on the scheme's allowed leakage, and deletion cannot undo prior observations. See [Bost, Minaud and Ohrimenko, §§4.1–4.2](https://acmccs.github.io/papers/p1465-bostA.pdf#page=4).
- you are tempted to reach for order-preserving or deterministic encryption to make SQL work. That leaks far more than this does.

The OXT exhibit is a construction-and-leakage lesson, not a production recommendation. It supports only two-term `AND`, reveals the selected s-term lookup and list size, every membership-test position, conditional point equalities, final result volume, and requested document identifiers. The PEKS exhibit is likewise a construction-and-attack lesson. Public-key tag creation can be useful when senders must not share the recipient’s search secret, but basic PEKS adds a full tag scan, exposes deterministic trapdoors, permits offline guessing for low-entropy words, and supplies no sender authentication or tag/body binding. The fuzzy exhibit is useful for studying the accuracy/leakage trade-off of one published gram construction; it is not evidence that all fuzzy encrypted-search designs leak the same trace. The MUSE exhibit is useful for studying authorization and user/server collusion; its split-trust route is appropriate only when the QM/DH non-collusion assumption and remaining result-length leakage are credible.

---

## Live Demo

https://systemslibrarian.github.io/crypto-lab-search-vault/

You can: step the index build for any of the 14 keywords; search real and non-existent keywords and watch the server's log fill; observe a realistically skewed round; read the three SSE leakage views; run both inference attacks at any level of adversary background-knowledge error; try to deanonymise tokens yourself; time 50 searches; compare a real naïve conjunction with bounded OXT; measure five equality/intersection controls; inspect the fixed-result Path ORAM cost; build real PEKS tags, repeat a trapdoor, and run successful, absent-target, and zero-guess bounded dictionary cases; vary a fuzzy threshold and inspect real candidate, cost, error, and query-neighborhood evidence; then run a multi-user known-query attack and inspect QM, DH, reader and combined split-trust views.

---

## What Can Go Wrong

- **Access-pattern leakage is not a footnote.** With exact background statistics, the attack in Exhibit 4 recovers all 14 queries in tens of milliseconds. The jitter slider is a synthetic sensitivity control; no value is calibrated to realistic attacker error.
- **Result volume is visible in this design.** A unique size identifies a candidate only given correct external counts for the relevant vocabulary. Making reply sizes equal does not hide the directly observed index probe count. A volume-hiding design has to account for those observations as well as the replies.
- **Deterministic tokens link queries over time.** The server cannot read a token, but it recognises every repeat, so it can build a per-user query-frequency profile and line it up against public word-frequency data.
- **Background similarity is an assumption to evaluate.** The adversary needs statistics for a *similar* corpus, not yours — leaked archives, public filings, and comparable organisations all supply them.
- **A static index hides an ongoing hazard.** This demo builds the index once. Adding documents later leaks whether a new document matches an earlier query unless the scheme is explicitly forward-private.
- **Tampering fails closed, and that is deliberate.** Each posting is sealed with its own address as associated data, so a server that relocates, forges or flips a row causes the whole result to be rejected rather than silently mis-answered. Six tests cover this path.
- **Authentic records can still form an incomplete or stale answer.** Omitting one valid posting leaves every returned AES-GCM ciphertext authentic; replaying a previously valid answer can also preserve record authenticity. The integrity exercise detects those cases only because the client retained an independent checkpoint for the expected answer and current snapshot. That checkpoint is intentionally a teaching construction, not a claim of a general verifiable-SSE protocol.
- **OXT changes leakage; it does not erase it.** This adapter avoids sending the full x-term posting list, but it reveals a repeatable stag for `s`, the s-list size, one candidate point and exact membership outcome per s-list row, result volume, and the final document-identifier access request. Same-x queries repeat candidate points only where their s-lists overlap; zero repeats therefore does not prove that x changed.
- **Exact XSet membership is not active result verification.** It avoids Bloom-filter false positives when the honest-but-curious server executes the lookup. AES-GCM rejects changed or relocated identifier ciphertexts, but a malicious server can still omit a valid match or falsely include an authentic s-list row that failed the x-term test. The client therefore gets neither active-server soundness/correctness nor completeness from these mechanisms; the static adapter also supplies no version/freshness proof. The complete OXT theorem is not claimed for the flat TSet substitution.
- **The ORAM comparison has a narrow trust boundary.** Padding this 24-document corpus to three logical fetches costs 144 encrypted block transfers under the displayed `Z=4`, `L=5`, one-document-per-block model. It hides final addresses and volume only from a separate non-colluding semi-honest storage server; it does not hide the OXT search transcript, query volume, or timing, and no ORAM is executed here.
- **An exposed PEKS trapdoor is a keyword oracle for a small dictionary.** Anyone with the public key and trapdoor can create a fresh tag for a candidate and invoke public `Test` locally. A secure channel can stop an outside capture, but not the search server that receives the trapdoor.
- **A bounded miss proves only a bounded miss.** If no tested candidate passes, the target may be absent or beyond the chosen bound. It does not establish trapdoor privacy or security.
- **Public writers are not authenticated.** Basic PEKS lets anyone with `X` make a tag, but does not prove a word appears in a separately encrypted body, bind tag to body, or authenticate the sender. `Test` also gives no completeness or freshness guarantee.
- **A trapdoor remains useful after its query.** A server can retain it and test existing and future tags. Equal-keyword tags are randomized before query, but repeated trapdoors, volume, and matching opaque identifiers remain visible after issuance.
- **A fuzzy gram hit is not yet a search result.** The `asudit`/`lawsuit` threshold-2 control is a real false-positive candidate from the listing construction. Returning it without client-side Levenshtein filtering would release documents outside the declared fuzzy predicate.
- **Opaque fuzzy bundles still reveal relations.** HMAC hides a gram’s text from a server without the key, but deterministic equality exposes bundle size, repeated grams, cross-query intersections, matching-row volume, and final document access. The default inference assumes three prior query labels became known out of band; it proves one extra neighborhood link under that assumption, not universal plaintext recovery.
- **The displayed fuzzy rates are bounded measurements.** Candidate rates cover this fixed 14-keyword vocabulary, and the final-document consistency check covers these 24 documents. They are not estimates for another corpus, and increasing `d` need not preserve their values.
- **Authorization does not erase equality leakage.** In iterative-testing MUSE, a colluding user can reveal its own query or index labels. Matching-row edges then propagate those labels to other readers and writers beyond the colluder’s permission.
- **Split trust moves the failure boundary.** QM learns result length and which shuffled replies are positive; DH knows which writer produced each reply. Either view alone omits the association in this model, but QM and DH collusion reconstructs it immediately.
- **A ZGBF can return a false positive.** It has no false negatives under the declared honest execution, but a non-member can map to a zero-XOR response. The page compares every result with its plaintext oracle and reports any measured false positive instead of replacing it with the expected answer.
- **A correct bounded run is not the SCC proof.** The browser uses Type-3 BLS12-381 and a 1024-bit Paillier teaching key, not the complete optimized construction or production parameters. Paillier is malleable and the lesson assumes honest-but-curious services; passing examples and negative controls establish this implementation’s behavior, not active-server security or general MUSE security.

---

## Real-World Usage

SSE offers indexed search with a specified leakage profile. FHE supports encrypted evaluation, with costs and metadata exposure that depend on the application and the evaluated circuit. The academic line for SSE runs Song–Wagner–Perrig (2000) → Curtmola et al.'s SSE-CKA security definitions (2006) → the OXT conjunctive scheme of Cash–Jarecki–Jutla–Krawczyk–Roşu–Steiner (2013) → the leakage-abuse attacks that reshaped the field's expectations (Islam–Kuzu–Kantarcioglu 2012, Cash–Grubbs–Perry–Ristenpart 2015) → forward- and backward-private dynamic schemes designed in their wake.

The lasting lesson is the one this demo is built around: for SSE, **the leakage profile is the security model.** A scheme is not "secure" or "insecure" in the abstract — it is secure *relative to a stated leakage function*, and whether that leakage is acceptable is a question about your data and your adversary, not about the cryptography.

For PEKS, public encryption changes who may create searchable data, not whether query artifacts need a threat model. Basic PEKS tags do not encrypt the body, authenticate the sender, hide the post-query access pattern, or protect a low-entropy exposed trapdoor from public guess verification.

For fuzzy encrypted search, typo tolerance introduces a second selection layer: a server-side candidate mechanism followed by a client-side predicate. The two layers can have different error profiles, and the larger deterministic query transcript can expose similarity even when the underlying exact tokens would only expose equality.

For multi-user encrypted search, access control and query privacy are separate obligations. A reader can be correctly denied writer B while a colluding server still uses equality edges through writer A to label that reader’s query and writer B’s matching ciphertext. Splitting query transformation from index hosting removes that particular combined view only while the two service roles remain non-colluding and the construction’s remaining leakage—here public authorization and QM-visible result length—is acceptable.

### Primary sources and construction boundary

- Cash, Grubbs, Perry, and Ristenpart, [*Leakage-Abuse Attacks Against Searchable Encryption*](https://doi.org/10.1145/2810103.2813700), CCS 2015 ([ePrint 2016/718](https://eprint.iacr.org/2016/718)) — the count attack that the Challenge asks for.
- Cash, Jarecki, Jutla, Krawczyk, Roşu, and Steiner, [*Highly-Scalable Searchable Symmetric Encryption with Support for Boolean Queries*](https://eprint.iacr.org/2013/169), CRYPTO 2013 — OXT construction, cross-tags, and conjunctive-search leakage basis.
- Li, Wang, Wang, Cao, Ren, and Lou, [*Enabling Efficient Fuzzy Keyword Search over Encrypted Data in Cloud Computing*](https://eprint.iacr.org/2009/593), ePrint 2009/593 / INFOCOM 2010 — §3.4’s edit-distance definition, §4.2 Algorithm 2’s deletion-gram sets, §5.1’s listing route, and §6’s completeness, false-positive, and fuzzy query-overlap trace. This lab uses an exact-map HMAC/AES-GCM adapter rather than reproducing the paper’s trie or performance evaluation.
- Van Rompay, Molva, and Önen, [*A Leakage-Abuse Attack Against Multi-User Searchable Encryption*](https://petsymposium.org/popets/2017/popets-2017-0034.pdf), PoPETs 2017(3), §§3.1–4.2 and Figure 2 — iterative testing, the keyword-access-pattern equivalence graph, user/server collusion and known-label propagation.
- Van Rompay, Molva, and Önen, [*Secure and Scalable Multi-User Searchable Encryption*](https://eprint.iacr.org/2018/090), SCC 2018, §§2–7 and Appendices A–C — reader/writer roles, leakage, BLS pairing transformation, ZGBF, additively-homomorphic OT shape, response unlinkability and the QM/DH non-collusion model. Exhibit 10 is the bounded adaptation described above, not the complete optimized scheme or a transferred proof.
- [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496.html), especially Appendix A — ristretto255 encodings, valid multiples, and invalid-encoding rejection cases pinned by the tests. The RFC does not prove DDH.
- Stefanov et al., [*Path ORAM: An Extremely Simple Oblivious RAM Protocol*](https://people.csail.mit.edu/devadas/pubs/PathORAMJACM.pdf) — the path, bucket, position-map, and stash model behind the derived transfer table.
- Naveed, [*The Fallacy of Composition of Oblivious RAM and Searchable Encryption*](https://eprint.iacr.org/2015/668) — why a separate ORAM store does not erase the search server’s transcript and why non-collusion is an assumption.
- Lai et al., [*Result Pattern Hiding Searchable Encryption for Conjunctive Queries*](https://eprint.iacr.org/2018/1168) — related OXT/HXT leakage terminology. This lab does not conflate HXT’s keyword-pair result pattern with every OXT result observation.
- Boneh, Di Crescenzo, Ostrovsky, and Persiano, [*Public Key Encryption with Keyword Search*](https://web.cs.ucla.edu/~rafail/PUBLIC/61.pdf), EUROCRYPT 2004 — original `KeyGen`, `PEKS`, `Trapdoor`, and `Test` construction and security game.
- [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380.html), especially §8.8 and Appendix J.9.1 — BLS12-381 hash-to-curve suite and the unit-test point.
- Byun et al., [*Off-Line Keyword Guessing Attacks on Recent Keyword Search Schemes over Encrypted Data*](https://doi.org/10.1007/11844662_6), 2006 — low-entropy keyword-space attack boundary.
- Rhee, Susilo, and Kim, [*Secure searchable public key encryption scheme against keyword guessing attacks*](https://www.jstage.jst.go.jp/article/elex/6/5/6_5_237/_pdf), 2009 — explicit public-PEKS-then-`Test` offline attack used here.
- Abdalla et al., [*Searchable Encryption Revisited: Consistency Properties, Relation to Anonymous IBE, and Extensions*](https://www.iacr.org/cryptodb/archive/2005/CRYPTO/927/927.pdf), CRYPTO 2005 — computational consistency and the anonymous-IBE relation.
- IRTF CFRG, [*Pairing-Friendly Curves* Internet-Draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/) — work-in-progress concrete estimate near 126 bits for BLS12-381. The lab deliberately makes no exact 128-bit claim.

**Sources reviewed 15 November 2026:** ePrint 2015/668 names Muhammad Naveed as its sole author, so the entry above was corrected from "Cash et al." on that date.

The original Boneh et al. PEKS paper uses a symmetric pairing. This implementation instead follows the algebra in Type-3 groups because BLS12-381 has no efficient G1↔G2 isomorphism. That engineering adaptation preserves the demonstrated correctness equation; it is not presented as inheriting the paper’s proof.

---

## How to Run Locally

```bash
npm install
npm run dev          # http://localhost:5173
npm test             # Python kit tests and unit tests, including the spec KATs
npm run build        # typecheck + production build
npm run test:mutations # clean baselines plus 33 fuzzy/MUSE source mutations
npm run test:challenge-mutations # proves that the Challenge tests notice a broken rule
npm run test:a11y    # axe-core WCAG 2.1 AA gate against the production build
npm run test:e2e     # the same Playwright run, including the functional claims suite
```

Both Playwright scripts build first and start `vite preview` on port **4237** automatically, so what is scanned and driven is what ships.

---

## Build & Verify

**250 unit tests in 25 files**, all passing, run by `npm test` and gating the deploy. Exhibit 9 adds 29 tests for the published gram example, bounded exhaustive completeness, cross-checks between distinct rolling-row and full-matrix Levenshtein implementations, index/query/response accounting, candidate filtering, final-document equality and server-bound access requests, retained opaque query bundles, server-visible overlap inference, invalid input, ciphertext binding, and isolated transcripts. Exhibit 10 adds 23 tests for pairing delegation, atomic authorization, known-label propagation, Paillier packing and selector randomization, ZGBF construction and aborts, split-server views, fresh query bytes, result-envelope binding, role separation, and a plaintext result oracle. Two clean-baseline mutation gates then apply 33 concrete source faults one at a time, require each named owning test to fail, restore exact source bytes, and re-run each unmodified baseline.

**19 published positive known-answer cases plus all 29 RFC 9496 invalid encodings:**

| File | Vectors |
| --- | --- |
| `src/core/prf.test.ts` | 6 × HMAC-SHA-256 from RFC 4231 §4 (cases 1, 2, 3, 4, 6, 7) |
| `src/core/prf.test.ts` | 1 × untruncated HMAC-SHA-512 from RFC 4231 §4.2 |
| `src/core/prf.test.ts` | 3 × SHA-256 from FIPS 180-4 (empty, `"abc"`, the 448-bit two-block message) |
| `src/core/aead.test.ts` | 2 × AES-256-GCM from the GCM specification's vector set (test cases 13 and 14), checked in both directions |
| `src/oxt/core.test.ts` | 6 × RFC 9496 Appendix A.1 ristretto255 multiples (`B[0]`, `B[1]`, `B[2]`, `B[6]`, `B[10]`, `B[15]`) plus all 29 Appendix A.2 invalid encodings |
| `src/peks/core.test.ts` | 1 × RFC 9380 Appendix J.9.1 BLS12381G1 hash-to-curve point, checked in both affine coordinates |

Beyond the KATs, the suite covers: index construction (one posting per keyword–document pair, distinct pseudorandom addresses, no two identical ciphertexts); search correctness for every keyword in the corpus; the miss path for unindexed keywords and random tokens; six SSE fail-closed cases; what the server's ledger does and does not record; leakage computations and inference attacks; and the query-integrity checkpoint. OXT tests independently pin the `F_X=2`, `F_I=3`, `F_Z=5` cancellation transcript; exercise wide little-endian scalar reduction and forced-zero retry; require 55 unique flat TSet rows and 55 sorted exact XSet elements; verify every one of the 91 keyword pairs in both operand orders against plaintext; reject unsupported grammar before a transcript; check the three required leakage controls plus repeated-s and identical-query cases; authenticate, bind, and corpus-check result identifiers; demonstrate why an authentic s-list row is not an active-server x-membership proof; and derive all four Path ORAM padding cases. PEKS tests pin an independently derived fixed `x=7, r=11` transcript; verify the two pairing routes and full H2 digest; require randomized equal-keyword tags; reject wrong keywords, foreign recipients, tampered digests, identity, malformed, non-canonical, and non-subgroup point encodings; prove the server record shape contains no keyword, scalar, randomness, body, or demo GT element; and exercise recovered, absent, truncated, zero-bound, normalized-duplicate, and wrong-recipient dictionaries.

**Functional browser gate:** `e2e/claims.spec.ts` drives the production build and asserts each SSE number against other rendered evidence rather than constants. `e2e/query-integrity.spec.ts` separately drives all four integrity cases plus unindexed-keyword refusal. `e2e/oxt.spec.ts` cross-checks rendered query volumes and counts against actual rows and match badges, measures naïve repeat-token flags, compares every full stag/xtoken/candidate byte under reversed operands, requires invalid input to clear evidence, distinguishes parser rejection from crypto execution failure, pins all five controlled traces and all four ORAM rows, and proves an in-flight completion cannot restore stale evidence. `e2e/peks.spec.ts` proves the sender/server record counts agree, repeated-word tag bytes differ in that measured run, every server tag receives `Test`, matched rows equal the verdict and ledger, repeated trapdoors match in all 48 bytes, the attack headline equals its first passing row, bounded misses make no security claim, build failure keeps dependent controls disabled, an in-flight attack cannot restore evidence after its trapdoor is retired, and a rebuild retires all prior-key evidence. `e2e/fuzzy.spec.ts` independently recomputes deletion grams, edit distances, threshold candidate sets, storage rows, response hits, and error rates; verifies the threshold-2 false positive is filtered before document access; and exercises zero-threshold, invalid-input, retired-evidence, and in-flight stale-completion controls. `e2e/muse.spec.ts` derives the authorized matching rows from the rendered plaintext oracle, checks that every rejected operation leaves the transcript unchanged, follows the known-label equality class, reconciles result/false-positive rows with shuffled response positivity, checks the explicit combined-server failure view, compares full repeated-query bytes, and exercises key-generation failure. Uncaught page or console errors fail the run.

**Challenge checks:** 12 of the unit tests belong to the Challenge. The Python kit has 18 tests of its own, and `npm test` runs them first. `e2e/challenge.spec.ts` runs real Python in the page. `npm run test:challenge-mutations` puts 32 deliberate mistakes into the rules of the game, one at a time. Each one changes the production build and makes a named test fail. The measured hashes are in `mutation-evidence-challenge.json`. `python/fixtures/keyword-recovery.json` holds one complete game that the page and the kit must both reproduce. Its tokens come from the OpenSSL command line and its overlaps from SQLite, not from this lab's code.

**Accessibility gate:** `@axe-core/playwright` scans the production build for WCAG 2.1 A/AA violations in the supported dark theme at desktop and 380px. The shared drive scans 46 learner states per viewport, including OXT arrival, valid and reversed queries, rejected grammar, controlled traces, the PEKS arrival/build/query/repeat/attack states, five fuzzy-search success/control/error states, the generated MUSE role, attack, split-view and collusion evidence, and the Challenge after a finished run and after an error. Arithmetic text and control contrast, non-text contrast ratchets, keyboard-reachable scrollers, focus visibility, reduced motion, unique landmarks, and horizontal reflow are separate enforced oracles. Zero new violations are required; a regression blocks deployment.

---

## Performance

In this direct SSE index, the server makes one lookup per returned posting plus one final miss, including for a query with no match. Exhibit 6 times 50 queries in the browser. Each query derives a token, probes the index, decrypts the postings with AES-GCM, and fetches the sealed document bodies from the simulated server. The timer reports total elapsed time divided by 50 and includes page updates. Opening the document bodies and checking answer completeness happen separately from the timed batch. The 14 keywords cycle in order, so the first eight occur four times and the remaining six occur three times. The lab does not time a plaintext index or measure relative overhead.

The attacks are comparably cheap: the count attack is a table lookup, and the IKK annealing (8 restarts × 12,000 iterations, plus a greedy polish) resolves 14 tokens in tens of milliseconds. Being cheap to attack is the point.

The bounded OXT query walks only the selected s-term list and performs one ristretto255 multiplication plus one exact XSet lookup per row. That is a teaching-workload statement, not a deployment benchmark or a claim about the paper’s optimized TSet. The Path ORAM table is derived arithmetic only: 48 encrypted block transfers per logical fetch and 144 after padding to three fetches under the displayed assumptions.

Basic PEKS has a different cost: this exhibit runs one pairing-based `Test` for every stored tag, so query work is proportional to the tag store rather than the number of matches. Each offline guess also constructs a real randomized tag and runs `Test`; the dictionary is deliberately small and the UI yields between guesses. No deployment-scale timing claim is made.

The fuzzy threshold ledger measures the current browser session’s real index associations, bytes, trapdoor count, exact-map lookups, returned rows, response bytes, and bounded error rates. On this vocabulary the three alternative indexes contain 14, 109, and 401 keyword–gram associations for `d=0,1,2`; those counts are test fixtures for this corpus, not an asymptotic or deployment benchmark.

The MUSE run generates one teaching Paillier key, performs real BLS12-381 pairings for three writers, builds one 64-cell ZGBF per requested index twice, and evaluates packed selectors. That bounded workload is intentionally small; no deployment latency, asymptotic improvement, or production-parameter claim is made.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Auxiliary-corpus sensitivity

[Revisiting the attacker’s knowledge in inference attacks against SSE](https://arxiv.org/abs/2504.09879), 14 April 2025, ACNS 2025, studies auxiliary-data similarity and sample size. Exhibit 4 now separates exact-target statistics, arbitrary statistic jitter, and independently sampled modeled corpora (64 documents, 12 from the same auxiliary generator, or a declared payroll-heavy distribution shift). Counts and co-occurrences come jointly from each corpus; counts are rescaled to the public target size for the count attack. The fixed handwritten target is not asserted to be drawn from that generator. Matrix RMSE and three actual seeded recovery results are evaluation metrics, not attacker inputs or a replication of the paper. Annealing is heuristic: no monotonic recovery guarantee, realistic-error calibration, or general SSE safety threshold is claimed.

## Low-leakage query recovery — 15 November 2026

[Your Keywords Know Each Other: Breaking SSE with <1% Leaked Documents](https://www.usenix.org/conference/usenixsecurity26/presentation/bian-mingyu) (Bian, Wang, Xu, Huang and Zhou, USENIX Security 2026) presents Whisper, a passive known-data attack on the access and volume patterns that starts from a leaked 0.1%–1% of the document set and densifies the resulting sparse keyword co-occurrence matrix with LLM-synthesised documents and pre-trained embeddings; the paper reports correct query recovery of 36–49% at 0.1% leakage, against 17–27% for the prior state-of-the-art attacks it measures, and above 80% on most datasets at 1%, with volume hiding having negligible effect and response padding to multiples of 500 degrading but not stopping recovery. Exhibit 4 still runs only the count attack and IKK annealing over this 24-document, 14-keyword vault with handwritten or sampled auxiliary statistics, uses no language model or embedding, and does not implement Whisper, so its recovery figures say nothing about the paper's results or about how a real corpus would fare under its attack.

## Curve status · Dec 2026

Reviewed **31 December 2026**. **OFFICIAL ACTION:** on 30 December 2026, ODNI, ONCD, NSA, CISA and NIST put **pairing-based cryptography** in the group to mitigate immediately, as part of the move to post-quantum cryptography. This lab computes pairings on BLS12-381, so that group includes it. The statement does not name BLS12-381, and it publishes no attack, cost, or security level. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **SSE security definitions and constructions.** Reza Curtmola, Juan Garay, Seny Kamara, Rafail Ostrovsky. Searchable Symmetric Encryption: Improved Definitions and Efficient Constructions. Journal of Computer Security 19(5), pp. 895–934, 2011. [doi:10.3233/jcs-2011-0426](https://doi.org/10.3233/jcs-2011-0426). Reviews the security notions for searchable symmetric encryption, proposes stronger definitions and gives constructions secure under them; the single-keyword index that Exhibits 1 to 3 build and observe follows its SSE-1 style.
- **Leakage-abuse attacks and the count attack.** David Cash, Paul Grubbs, Jason Perry, Thomas Ristenpart. Leakage-Abuse Attacks Against Searchable Encryption. ACM CCS 2015, pp. 668–679, 2015. [doi:10.1145/2810103.2813700](https://doi.org/10.1145/2810103.2813700). Recovers queries and plaintexts from the leakage profiles of searchable-encryption schemes and products, for different levels of server knowledge; Exhibit 4 runs the first step of its count attack, and the Challenge asks for the whole attack.
- **The attacker's auxiliary knowledge.** Marc Damie, Jean-Benoist Léger, Florian Hahn, Andreas Peter. Revisiting the Attacker's Knowledge in Inference Attacks Against Searchable Symmetric Encryption. ACNS 2025, LNCS 15826, pp. 370–399, 2025. [doi:10.1007/978-3-031-95764-2_15](https://doi.org/10.1007/978-3-031-95764-2_15). Revisits the attacker's knowledge that inference attacks against SSE assume; Exhibit 4's auxiliary-data modes (exact, jittered or independently sampled statistics) let you vary that knowledge yourself, without replicating the paper.
- **Leakage-abuse attack on multi-user search.** Cédric Van Rompay, Refik Molva, Melek Önen. A Leakage-Abuse Attack Against Multi-User Searchable Encryption. Proceedings on Privacy Enhancing Technologies 2017(3), pp. 168–178, 2017. [doi:10.1515/popets-2017-0034](https://doi.org/10.1515/popets-2017-0034). Shows that many multi-user searchable-encryption schemes leak more than the access pattern and that this extra leakage allows a simple, powerful attack; Exhibit 10 runs it, letting a server and one colluding reader label other readers' queries.
- **AES component.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). The defining AES construction specification for the component named in the lab.
- **SHA-2 component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The defining SHA-256 and SHA-512 function specification for the hash component.
- **HMAC component.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The defining keyed-hash message-authentication construction.
- **ristretto255 component.** H. de Valence, J. Grigg, M. Hamburg, I. Lovecruft, G. Tankersley, F. Valsorda. The ristretto255 and decaf448 Groups. RFC 9496, RFC Editor, 2023. [doi:10.17487/RFC9496](https://doi.org/10.17487/RFC9496). The prime-order group encoding specification for the named curve-group component.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [ORAM Vault](https://systemslibrarian.github.io/crypto-lab-oram-vault/)
- [PSI Gate](https://systemslibrarian.github.io/crypto-lab-psi-gate/)
- [FHE Arena](https://systemslibrarian.github.io/crypto-lab-fhe-arena/)
- [IBE Gate](https://systemslibrarian.github.io/crypto-lab-ibe-gate/)
- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)

<!-- END GENERATED RELATED DEMOS -->
