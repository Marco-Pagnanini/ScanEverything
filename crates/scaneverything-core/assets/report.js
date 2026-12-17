(function(){var e=[`critical`,`high`,`medium`,`low`],t=(e,t)=>t.length===0||t.includes(e.severity);function n(e,t){return e===t||e.endsWith(`/${t}`)||t.endsWith(`/${e}`)}function r(e,t){return e.cwe!==null&&e.cwe===t.cwe&&e.line!==null&&e.line===t.line&&!!e.file&&!!t.file&&n(e.file,t.file)}function i(e){let t=e.filter(e=>e.kind!==`static`);return new Set(e.filter(e=>e.kind===`static`&&t.some(t=>r(e,t))))}function a(e){let t={critical:0,high:0,medium:0,low:0};for(let n of e)t[n.severity]++;return t}function o(e){return e.startsWith(`pkg:`)?e.slice(e.lastIndexOf(`/`)+1):e.split(/[\\/]/).filter(Boolean).pop()??e}function s(e){if(e.file&&!e.package){let t=e.line===null?``:`:${e.line}`;return{short:o(e.file)+t,full:e.file+t}}return e.package?{short:o(e.package),full:e.package}:null}function c(e){let t=e.match(/\d+/)?.[0];return t?`https://cwe.mitre.org/data/definitions/${t}.html`:null}function l(t,n=5){let r=i(t);return t.filter(e=>e.security&&(e.severity===`critical`||e.severity===`high`)).sort((t,n)=>e.indexOf(t.severity)-e.indexOf(n.severity)||Number(r.has(n))-Number(r.has(t))).slice(0,n)}function u(e){return String(e??``).replace(/&/g,`&amp;`).replace(/</g,`&lt;`).replace(/>/g,`&gt;`).replace(/"/g,`&quot;`).replace(/'/g,`&#39;`)}var d=(e,t,n=`${t}s`)=>`${e} ${e===1?t:n}`,f=e=>`<div class="ph-text">${u(e)}</div>`,p=e=>`<div class="theory">${e}</div>`,m={critical:`Critical`,high:`High`,medium:`Medium`,low:`Low`};function h(e){let t=e.getFullYear();return e.getMonth()>=8?`${t}/${t+1}`:`${t-1}/${t}`}function g(e){for(let t of e){let e=t.status===`ok`?t.metric?.match(/(\d+(?:\.\d+)?)% lines/):null;if(e)return Number(e[1])}return null}var _=[`Build`,`Copy dependencies`];function v(e,t){if(_.includes(e.name))return`build`;if(e.name===`Start app`)return`dynamic`;let n=t.find(t=>t.name.toLowerCase()===e.name.toLowerCase());return n&&n.kind!==`static`?`dynamic`:`static`}function y(e){return e.status===`failed`?`failed`:e.status===`skipped`?`skipped`:e.metric?e.metric:_.includes(e.name)||e.name===`Start app`?`done`:d(e.findings,`finding`)}function b(e,t,n){return`<svg width="${t}" height="${n}" viewBox="0 0 100 128" aria-hidden="true"><defs><linearGradient id="${e}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4a8fe0"/><stop offset=".55" stop-color="#f2a6d2"/><stop offset="1" stop-color="#b13f7d"/></linearGradient></defs><path d="M0 50A50 50 0 0 1 100 50V112C100 121.5 92.5 128 83.5 128C76 128 71.5 122 66.7 122C61.5 122 57 128 50 128C43 128 38.5 122 33.3 122C28.5 122 24 128 16.5 128C7.5 128 0 121.5 0 112Z" fill="url(#${e})"/><ellipse cx="34" cy="52" rx="9" ry="12" fill="#fff"/><ellipse cx="66" cy="52" rx="9" ry="12" fill="#fff"/></svg>`}function x(e,t,n){return`<section class="flow" data-n="${u(e)}" data-title="${u(t)}"><h2><span class="n">${u(e)}</span>${u(t)}</h2>${n.join(``)}</section>`}function S(e,t){return`<span class="chip ${t===`static`?`st`:`dy`}">${u(e)}</span>`}function C(e){return e.report.steps.filter(t=>t.status===`ok`&&v(t,e.tools)!==`build`&&t.name!==`Start app`).map(t=>({name:t.name,kind:v(t,e.tools)}))}function w(e){let t=e.report.findings,n=[[t.length,`warnings`],[e.proven.size,`exploited (confirmed by a dynamic tool)`],[t.filter(e=>e.security).length,`security warnings`],e.coverage===null?e.mutation?.score==null?null:[`${e.mutation.score}%`,`mutation score`]:[`${e.coverage}%`,`line coverage`]].filter(e=>e!==null),r=C(e),i=e.date.toLocaleDateString(`en-GB`,{day:`numeric`,month:`long`,year:`numeric`}),a=`Results of ${d(r.length,`tool`)} run on ${e.project}: static analysis of the code and its dependencies${r.some(e=>e.kind!==`static`)?`, dynamic analysis of the running program`:``}.`;return`<div class="page cover"><div class="pb">
<div class="cv-logo">${b(`lg-cover`,56,72)}<div><div class="cv-word">Scan <b>Everything</b></div><div class="cv-sub">Security testing report · generated ${u(i)}</div></div></div>
<div class="cv-main"><div class="cv-kicker">Vulnerabilities identification and exploitation</div><h1>${u(e.project)}</h1><p class="cv-lead">${u(a)}</p>
<div class="cv-kpis">${n.map(([e,t])=>`<div><b>${u(e)}</b><span>${u(t)}</span></div>`).join(``)}</div></div>
<table class="kv">
<tr><th>Student</th><td>${e.student.trim()?u(e.student.trim()):`<span class="ph-inline">Name, surname, student ID</span>`}</td></tr>
<tr><th>Project material</th><td>${u(e.project)} · <span class="ph-inline">XLS file name</span></td></tr>
<tr><th>Submission date</th><td><span class="ph-inline">dd/mm/yyyy</span></td></tr>
<tr><th>Use of generative AI</th><td><span class="ph-inline">Declare where and how generative AI was used</span></td></tr>
<tr><th>Tools</th><td>${r.map(e=>S(e.name,e.kind)).join(``)}</td></tr>
</table></div></div>`}function T(e){let t=e.report.steps,n=e=>`<div class="fl-step${e.status===`ok`?``:` off`}"><b>${u(e.name)}</b><br>${u(y(e))}</div>`,r=t.filter(t=>v(t,e.tools)===`build`),i=(r,i)=>{let a=t.filter(t=>v(t,e.tools)===r);return a.length?`<div class="fl-lane ${r===`static`?`st`:`dy`}"><span class="fl-tag">${i}</span>${a.map(n).join(`<span class="fl-arrow">→</span>`)}</div>`:``},a=`<figure><div class="flow">${r.length?`<div class="fl-build">${r.map(n).join(``)}</div><span class="fl-arrow">→</span>`:``}<div class="fl-col">${i(`static`,`Static`)}${i(`dynamic`,`Dynamic`)}</div></div><figcaption>Figure 1. Steps of this run and what each produced.</figcaption></figure>`,o=t.filter(t=>v(t,e.tools)!==`build`&&t.name!==`Start app`).map(t=>{let n=e.tools.find(e=>e.name.toLowerCase()===t.name.toLowerCase());return`<tr><td class="nw"><b>${u(t.name)}</b><div class="src">${u(n?.source?`user manifest`:`built in`)}</div></td><td>${S(v(t,e.tools),v(t,e.tools))}</td><td>${u(n?.description??``)}${n?.command?`<div class="cmd">${u(n.command)}</div>`:``}</td><td>${u(y(t))}</td></tr>`}),s=o.length?`<h3>2.2 Tools</h3><table class="tb"><thead><tr><th>Tool</th><th>Type</th><th>What it does · command</th><th>Result</th></tr></thead><tbody>${o.join(``)}</tbody></table>`:``;return x(`2`,`Explanation of the adopted process`,[`<h3>2.1 Process</h3>`,f(`Describe the process you followed: how you chose the tools, how you configured them and how you checked their warnings.`),a,s,p(`<b>Static and dynamic analysis.</b> Static tools read the source code, the bytecode or the dependency list without running the program, so they can reach every path but report possible problems. Dynamic tools run the program with real inputs, so what they report did happen, but only on the paths those inputs reached.`)])}function E(t){let n=t.report.findings,r=a(n),i=`<div class="sev">${e.filter(e=>!t.severities?.length||t.severities.includes(e)).map(e=>`<div class="sv sv-${e}"><b>${r[e]}</b><span>${m[e]}</span></div>`).join(``)}</div>`,o=new Map;for(let e of n)e.cwe&&o.set(e.cwe,(o.get(e.cwe)??0)+1);let s=[...o.entries()].sort((e,t)=>t[1]-e[1]).slice(0,10),c=s[0]?.[1]??1,l=s.length?`<figure><div class="bars">${s.map(([e,t])=>`<div class="br"><span>${u(e)}</span><div class="bt"><i style="width:${(t/c*100).toFixed(1)}%"></i></div><b>${t}</b></div>`).join(``)}</div><figcaption>Figure 2. Warnings by CWE${o.size>s.length?`, the ${s.length} most frequent of ${o.size}`:``}.</figcaption></figure>`:``,p=[...new Set(n.map(e=>e.tool))].map(e=>{let t=n.filter(t=>t.tool===e),r=a(t);return{tool:e,kind:t[0].kind,items:t,n:r}}).sort((e,t)=>t.items.length-e.items.length).map(t=>`<tr><td class="nw"><b>${u(t.tool)}</b></td><td>${S(t.kind,t.kind)}</td><td class="r">${t.items.length}</td><td class="r">${t.items.filter(e=>e.security).length}</td>${e.map(e=>`<td class="r">${t.n[e]}</td>`).join(``)}</tr>`),h=p.length?`<h3>3.2 Warnings by tool</h3><table class="tb"><thead><tr><th>Tool</th><th>Type</th><th class="r">Warnings</th><th class="r">Security</th>${e.map(e=>`<th class="r">${m[e]}</th>`).join(``)}</tr></thead><tbody>${p.join(``)}</tbody></table>`:``,g=n.filter(e=>e.kind===`static`).length,_=n.length-g,v=g>0&&_>0?`<h3>3.3 Static and dynamic overlap</h3><div class="two"><figure><div class="venn"><div class="vc vs"><b>${g}</b><span>static</span></div><div class="vc vd"><b>${_}</b><span>dynamic</span></div><div class="vx"><b>${t.proven.size}</b></div></div><figcaption>Figure 3. Static and dynamic warnings; the middle number is the static warnings a dynamic tool also reported.</figcaption></figure><p>A static warning counts as shared when a dynamic tool reported the same CWE at the same file and line. Shared warnings are the ones the dynamic part confirmed.</p></div>`:``;return x(`3`,`Summary of warnings`,[`<h3>3.1 Warnings by severity</h3>`,i,`<p class="note">${d(n.length,`warning`)} in total, ${n.filter(e=>e.security).length} about security.${t.severities?.length?` Severities included in this report: ${t.severities.map(e=>m[e]).join(`, `)}.`:``}</p>`,l,h,v,f(`Comment the numbers: which tools agree, which warnings you expect to be false positives and why.`)])}function D(e,t,n){let r=s(e),i=e.cwe?c(e.cwe):null,a=[`<span class="tag sev-${e.severity}">${m[e.severity]}</span>`,S(e.tool,e.kind),e.cwe?i?`<a href="${u(i)}">${u(e.cwe)}</a>`:u(e.cwe):``,e.cve?u(e.cve):``,r?`<code>${u(r.full)}</code>`:``].filter(Boolean),o=n.proven.has(e)?`<div class="verdict"><span class="tp">Confirmed by a dynamic tool</span><span>A dynamic tool reported the same CWE at this line.</span></div>`:`<div class="verdict"><span class="tbd">Verdict to fill in</span><span>True positive or false positive, with the reason.</span></div>`,l=O(n.sources?.get(e),e.line),d=e.flow.length>0?j(e.flow,t):``;return`<div class="keep ex-head"><h3>4.${t+1} ${u(e.title)}</h3><div class="ex-meta">${a.join(` · `)}</div></div>
<table class="kv"><tbody><tr><th>Rule</th><td>${u(e.rule)}</td></tr>${e.description?`<tr><th>Tool message</th><td>${u(e.description)}</td></tr>`:``}</tbody></table>
${l}${d}${o}${f(`Attack vector: the input you sent, the request or the test, and what happened.`)}${f(`Fix: the change that removes the problem, and how you checked it.`)}<div class="ex-end"></div>`}function O(e,t){return!e||e.lines.length===0?``:`<div class="code">${e.lines.map((n,r)=>{let i=e.from+r;return`<div class="cl${i===t?` vuln`:``}"><span class="ln">${i}</span><span>${u(n)||` `}</span></div>`}).join(``)}</div>`}var k=(e,t)=>e===0?`Source`:e===t-1?`Sink`:`Step ${e}`;function A(e){let t=e.length>8,n=t?420:250,r=t?24:46,i=t?10:22,a=e.map((a,o)=>{let s=o*(r+i),c=o===e.length-1,l=c?`#fde8ec`:o===0?`#e8effc`:`#fff`,d=c?`#cf2d4c`:o===0?`#2563d9`:`#c9ccca`,f=a.code??a.message??``,p=t?44:36,m=f.length>p?`${f.slice(0,p-1)}…`:f,h=o<e.length-1?`<line x1="${n/2}" y1="${s+r}" x2="${n/2}" y2="${s+r+i-4}" stroke="#8a918d" stroke-width="1.5"/><path d="M${n/2-4} ${s+r+i-8}L${n/2} ${s+r+i-2}L${n/2+4} ${s+r+i-8}" fill="none" stroke="#8a918d" stroke-width="1.5"/>`:``;return`<rect x="1" y="${s+1}" width="${n-2}" height="${r-2}" rx="9" fill="${l}" stroke="${d}" stroke-width="1.5"/><text x="12" y="${s+(t?16:18)}" font-size="10.5" font-weight="700" fill="${c?`#a3122f`:`#141816`}">${k(o,e.length)}${a.line===null?``:` · line ${a.line}`}</text><text x="${t?128:12}" y="${s+(t?16:34)}" font-size="10" font-family="ui-monospace,Menlo,monospace" fill="#3d4440">${u(m)}</text>${h}`}).join(``),o=e.length*(r+i)-i;return`<svg class="tg" width="${n}" height="${o}" viewBox="0 0 ${n} ${o}" role="img" aria-label="Taint flow">${a}</svg>`}function j(e,t){let n=e.map((t,n)=>`<tr${n===e.length-1?` class="hit"`:``}><td class="nw">${k(n,e.length)}</td><td class="r">${t.line??``}</td><td><code>${u(t.code??``)}</code></td><td>${u(t.message??``)}</td></tr>`).join(``);return`<figure><div class="taint-g">${A(e)}</div><figcaption>Figure 4.${t+1}. Taint flow reported by the tool, from the source to the sink.</figcaption></figure><table class="tb"><thead><tr><th>Node</th><th class="r">Line</th><th>Code</th><th>What happens</th></tr></thead><tbody>${n}</tbody></table>`}function M(e){return e.exploits.length===0?``:x(`4`,`Exploitations`,[`<p>One block for each warning chosen for exploitation. The tag says whether a dynamic tool already reproduced it.</p>`,...e.exploits.map((t,n)=>D(t,n,e))])}function N(e){let t=e.mutation;if(e.coverage===null&&!t)return``;let n=[];if(e.coverage!==null){let t=(e,t)=>e+t===0?null:Math.floor(e*100/(e+t)),r=e.report.steps.flatMap(e=>e.coverage??[]).map(e=>{let n=t(e.linesCovered,e.linesMissed),r=t(e.branchesCovered,e.branchesMissed);return`<tr><td>${u(e.name)}</td><td><div class="cov"><i style="width:${n??0}%"></i></div></td><td class="r">${n===null?`n/a`:`${n}%`}</td><td class="r">${e.linesCovered} / ${e.linesCovered+e.linesMissed}</td><td class="r">${r===null?`n/a`:`${r}%`}</td></tr>`});n.push(`<h3>6.1 Line coverage</h3><div class="covrow"><span>JaCoCo, whole project</span><div class="cov"><i style="width:${Math.min(e.coverage,100)}%"></i></div><b>${e.coverage}%</b></div>`),r.length&&n.push(`<table class="tb pkg"><thead><tr><th>Package</th><th>Lines</th><th class="r"></th><th class="r">Covered</th><th class="r">Branches</th></tr></thead><tbody>${r.join(``)}</tbody></table>`)}if(t){let r=e=>e===null?`n/a`:`${e}%`;n.push(`<h3>6.${e.coverage===null?1:2} Mutation testing (PIT)</h3><div class="mbox"><span class="mb-k">Mutation score</span><b class="mb-score">${r(t.score)}</b><span>${t.killed} killed · ${t.survived} survived · ${t.noCoverage} no coverage${t.other?` · ${t.other} timed out or errors`:``} · ${t.mutants} mutants</span><span>Test strength ${r(t.testStrength)}</span></div>`),t.classes.length&&n.push(`<table class="tb"><thead><tr><th>Class</th><th class="r">Mutants</th><th class="r">Killed</th><th class="r">Survived</th><th class="r">No coverage</th><th class="r">Score</th></tr></thead><tbody>${t.classes.map(e=>`<tr><td>${u(e.class)}</td><td class="r">${e.mutants}</td><td class="r">${e.killed}</td><td class="r">${e.survived}</td><td class="r">${e.noCoverage}</td><td class="r">${r(e.score)}</td></tr>`).join(``)}</tbody></table>`)}return n.push(p(`<b>Stop criterion.</b> Coverage says which lines the tests execute; it does not say whether the tests would notice a wrong result. Mutation testing measures that: PIT changes one small piece of the code at a time and checks whether some test fails.`),f(`Explain when you stopped testing and why these numbers are enough, or what is still missing.`)),x(`6`,`Stop criterion`,n)}function P(e){let t=[`<div class="card"><h3>Taint analysis</h3><p>Data from a source (a request parameter, a file) is tainted. Each statement generates taint when it reads a source or copies a tainted value, and kills it when it sanitizes or overwrites the value. A warning is raised when tainted data reaches a sink such as a SQL query or a shell command.</p><div class="formula">OUT[s] = GEN[s] ∪ (IN[s] − KILL[s])</div></div>`,`<div class="card"><h3>Coverage criteria</h3><p>Statement coverage asks that every statement runs once; branch coverage that every branch outcome is taken; path coverage that every path runs. Each criterion is stronger than the one before.</p><div class="formula">line coverage = covered lines / all lines</div></div>`,`<div class="card"><h3>Mutation score</h3><p>A mutant is killed when at least one test fails on it. Mutants no test executes cannot be killed.</p><div class="formula">score = killed / all mutants</div><div class="formula">test strength = killed / mutants some test executes</div></div>`,`<div class="card"><h3>Warnings</h3><p>A true positive is a warning that points at a real vulnerability; a false positive does not. A dynamic tool that reproduces a static warning turns it into a confirmed one.</p><div class="formula">precision = true positives / warnings</div></div>`],n=e.report.findings.map((e,t)=>{let n=s(e);return`<tr><td class="r">${t+1}</td><td><span class="tag sev-${e.severity}">${m[e.severity]}</span></td><td class="nw">${u(e.tool)}</td><td>${u(e.title)}</td><td class="nw">${u(e.cwe??e.cve??``)}</td><td class="loc">${u(n?.short??``)}</td></tr>`});return x(`A`,`Appendix`,[`<h3>A.1 Theory</h3>`,`<div class="apx">${t.join(``)}</div>`,...n.length?[`<h3>A.2 All warnings</h3>`,`<table class="tb"><thead><tr><th class="r">#</th><th>Severity</th><th>Tool</th><th>Warning</th><th>CWE</th><th>Location</th></tr></thead><tbody>${n.join(``)}</tbody></table>`]:[]])}function F(e){let n=e.severities??[],r={...e.report,findings:e.report.findings.filter(e=>t(e,n))},a={...e,report:r,severities:n,proven:new Set([...i(e.report.findings)].filter(e=>t(e,n))),coverage:g(e.report.steps)},o=`Security Testing ${h(e.date)} · ${e.project}`,s=[w(a),T(a),E(a),M(a),N(a),P(a)].join(`
`);return`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>${u(e.project)} · Security testing report</title>
<style>${L}</style></head>
<body><div class="doc" data-head="${u(o)}" data-logo="${u(b(`ID`,17,22))}">
${s}
</div><script>${I}<\/script></body></html>`}var I=`(function () {
  function run() {
    var doc = document.querySelector(".doc");
    if (!doc || doc.getAttribute("data-paged")) return;
    doc.setAttribute("data-paged", "1");
    var pages = [];
    function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }
    function newPage(sec) {
      var p = el("div", "page");
      var rh = el("div", "rh", "<span></span><span></span>");
      rh.children[0].textContent = doc.getAttribute("data-head");
      rh.children[1].textContent = sec.n + " · " + sec.title;
      p.appendChild(rh);
      var b = el("div", "pb");
      p.appendChild(b);
      doc.appendChild(p);
      pages.push({ page: p, sec: sec });
      return b;
    }
    function over(b) { return b.scrollHeight > b.clientHeight + 1; }
    function isHead(e) { return e && (/^H[23]$/.test(e.tagName) || e.classList.contains("keep")); }
    function carryHead(b) { var last = b.lastElementChild; if (isHead(last) && b.children.length > 1) { b.removeChild(last); return last; } return null; }
    function place(block, b, sec) {
      b.appendChild(block);
      if (!over(b)) return b;
      b.removeChild(block);
      if (block.tagName === "TABLE" && block.tBodies.length) return split(block, b, sec);
      if (b.children.length === 0) { b.appendChild(block); return b; }
      var head = carryHead(b);
      var next = newPage(sec);
      if (head) next.appendChild(head);
      return place(block, next, sec);
    }
    function split(table, b, sec) {
      var rows = [].slice.call(table.tBodies[0].rows);
      var part = table.cloneNode(false);
      if (table.tHead) part.appendChild(table.tHead.cloneNode(true));
      var tb = document.createElement("tbody");
      part.appendChild(tb);
      b.appendChild(part);
      var i = 0;
      for (; i < rows.length; i++) {
        tb.appendChild(rows[i]);
        if (over(b)) { tb.removeChild(rows[i]); break; }
      }
      if (i === rows.length) return b;
      if (i === 0) {
        b.removeChild(part);
        var head = carryHead(b);
        if (b.children.length === 0) { b.appendChild(part); tb.appendChild(rows[0]); i = 1; }
        else { var n0 = newPage(sec); if (head) n0.appendChild(head); return split(rest(table, rows, 0), n0, sec); }
      }
      return split(rest(table, rows, i), newPage(sec), sec);
    }
    function rest(table, rows, from) {
      var t = table.cloneNode(false);
      if (table.tHead) t.appendChild(table.tHead.cloneNode(true));
      var tb = document.createElement("tbody");
      for (var k = from; k < rows.length; k++) tb.appendChild(rows[k]);
      t.appendChild(tb);
      return t;
    }
    var cover = doc.querySelector(".page.cover");
    if (cover) pages.push({ page: cover, sec: { n: "", title: "Cover" } });
    [].slice.call(doc.querySelectorAll("section.flow")).forEach(function (s) {
      var sec = { n: s.getAttribute("data-n"), title: s.getAttribute("data-title") };
      var blocks = [].slice.call(s.children);
      doc.removeChild(s);
      var b = newPage(sec);
      blocks.forEach(function (block) { b = place(block, b, sec); });
    });
    var mark = doc.getAttribute("data-logo");
    pages.forEach(function (p, i) {
      var rf = el("div", "rf");
      rf.innerHTML = '<span class="rf-brand">' + mark.replace(/ID/g, "lg-" + (i + 1)) + "<span>Scan <b>Everything</b></span></span>" +
        '<span class="rf-sec"></span><span class="rf-num">' + (i + 1) + " / " + pages.length + "</span>";
      rf.querySelector(".rf-sec").textContent = p.sec.title;
      p.page.appendChild(rf);
    });
  }
  if (document.readyState === "complete") run(); else window.addEventListener("load", run);
})();`,L=`
body{margin:0;background:#e9ebea}
.doc{display:flex;flex-direction:column;align-items:center;gap:28px;padding:32px 0 48px;font-family:'Plus Jakarta Sans',ui-sans-serif,system-ui,sans-serif;color:#141816}
.doc>section.flow{width:666px}
.page{position:relative;display:flex;flex-direction:column;width:794px;height:1123px;box-sizing:border-box;padding:56px 64px 92px;background:#fff;box-shadow:0 1px 3px rgba(20,28,24,.12),0 8px 28px rgba(20,28,24,.08);overflow:hidden;font-size:12.5px;line-height:1.55}
.pb{flex:1 1 auto;min-height:0;overflow:hidden}
.rh{display:flex;justify-content:space-between;margin-bottom:26px;padding-bottom:10px;border-bottom:1px solid #e3e5e4;font-size:10.5px;letter-spacing:.04em;text-transform:uppercase;color:#646b67}
.rf{position:absolute;left:64px;right:64px;bottom:32px;display:flex;align-items:center;gap:14px;padding-top:12px;border-top:1px solid #e3e5e4;font-size:10.5px;color:#646b67}
.rf-brand{display:flex;align-items:center;gap:8px;font:600 13px 'Plus Jakarta Sans',system-ui,sans-serif;color:#141816;letter-spacing:-.02em}
.rf-brand b,.cv-word b{color:#b13f7d;font-weight:600}
.rf-sec{flex:1;text-align:center}
.rf-num{font-variant-numeric:tabular-nums}
h1{margin:0;font:700 46px/1.05 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:-.035em}
h2{display:flex;align-items:center;gap:12px;margin:0 0 16px;font:700 21px/1.2 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:-.02em}
h2 .n{display:grid;place-items:center;width:30px;height:30px;border-radius:9px;background:#fbe9f3;color:#b13f7d;font-size:15px}
h3{margin:18px 0 8px;font:700 13.5px 'Plus Jakarta Sans',system-ui,sans-serif}
p{margin:0 0 10px}
a{color:#2563d9;text-decoration:none}
code{font:11px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
figure{margin:14px 0} figcaption{margin-top:6px;font-size:10.5px;color:#646b67}
.note{margin-top:8px;font-size:11.5px;color:#646b67}
.ph-text{margin-top:14px;padding:10px 12px;border:1.5px dashed #c9ccca;border-radius:10px;color:#646b67;font-style:italic}
.ph-inline{color:#8a918d;font-style:italic;border-bottom:1px dashed #c9ccca}
.chip{display:inline-block;margin:0 4px 4px 0;padding:1px 8px;border-radius:999px;font:600 10.5px/1.7 'Plus Jakarta Sans',system-ui,sans-serif}
.chip.st{color:#2563d9;background:#e8effc}.chip.dy{color:#c24d14;background:#fbeee6}
.cover{padding-top:64px}
.cv-logo{display:flex;align-items:center;gap:16px}
.cv-word{font:600 24px 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:-.03em}
.cv-sub{font-size:11.5px;color:#646b67}
.cv-main{margin:150px 0 70px;padding:34px 0;border-top:3px solid #141816}
.cv-kicker{margin-bottom:10px;font:600 11px 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:.08em;text-transform:uppercase;color:#b13f7d}
.cv-lead{max-width:520px;margin-top:14px;font-size:14px;color:#3d4440}
.cv-kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:30px}
.cv-kpis div{padding:14px 16px;border-radius:12px;background:#f4f5f4}
.cv-kpis b{display:block;font:700 26px/1 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:-.02em;margin-bottom:6px}
.cv-kpis span{font-size:11px;color:#646b67}
.kv{width:100%;border-collapse:collapse}
.kv th{width:150px;padding:9px 0;text-align:left;font-weight:600;color:#646b67;vertical-align:top;border-bottom:1px solid #eceeec}
.kv td{padding:9px 0;border-bottom:1px solid #eceeec;overflow-wrap:anywhere}
.tb{width:100%;border-collapse:collapse;font-size:11.5px}
.tb th{padding:7px 10px;text-align:left;font:600 10px 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:.05em;text-transform:uppercase;color:#646b67;background:#f4f5f4;border-bottom:1px solid #e3e5e4}
.tb td{padding:7px 10px;border-bottom:1px solid #eceeec;vertical-align:middle;overflow-wrap:anywhere}
.tb .nw,.tb .r,.chip,.tag{white-space:nowrap;overflow-wrap:normal}
.tb .r{text-align:right;font-variant-numeric:tabular-nums}
.tb .loc{font:10.5px ui-monospace,SFMono-Regular,Menlo,monospace}
.theory{margin-top:14px;padding:12px 14px;border-left:3px solid #b13f7d;border-radius:0 10px 10px 0;background:#fbf4f8;font-size:11.5px}
.flow{display:flex;align-items:center;gap:8px;padding:16px;border-radius:12px;background:#f7f8f7}
.fl-build{display:flex;flex-direction:column;gap:6px;width:110px}
.fl-col{flex:1;display:flex;flex-direction:column;gap:8px;min-width:0}
.fl-lane{display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:8px;border-radius:10px;border:1px dashed}
.fl-lane.st{border-color:#9db8ee;background:#f1f5fd}
.fl-lane.dy{border-color:#eab89c;background:#fdf5f0}
.fl-tag{width:100%;font:600 10px 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:.05em;text-transform:uppercase;color:#646b67}
.fl-step{flex:1;min-width:80px;padding:6px 8px;border-radius:8px;background:#fff;border:1px solid #e3e5e4;font-size:10.5px;line-height:1.3}
.fl-step.off{color:#8a918d;border-style:dashed}
.fl-arrow{color:#8a918d}
.sev{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.sv{padding:12px 14px;border-radius:12px;border:1px solid #e3e5e4}
.sv b{display:block;font:700 24px/1.1 'Plus Jakarta Sans',system-ui,sans-serif}
.sv span{font-size:11px;color:#646b67}
.sv-critical b{color:#cf2d4c}.sv-high b{color:#b86200}.sv-medium b{color:#957a00}.sv-low b{color:#5b6b80}
.tag{display:inline-block;padding:1px 7px;border-radius:6px;font:600 10px/1.6 'Plus Jakarta Sans',system-ui,sans-serif;color:#fff}
.tag.sev-critical{background:#cf2d4c}.tag.sev-high{background:#b86200}.tag.sev-medium{background:#957a00}.tag.sev-low{background:#5b6b80}
.bars{display:flex;flex-direction:column;gap:7px;padding:14px 16px;border-radius:12px;background:#f7f8f7}
.br{display:grid;grid-template-columns:150px 1fr 30px;align-items:center;gap:10px;font-size:11px}
.br b{text-align:right;font-variant-numeric:tabular-nums}
.bt{height:12px;border-radius:4px;background:#e9ebea;overflow:hidden}
.bt i,.cov i{display:block;height:100%}
.bt i{background:#b13f7d}
.two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;align-items:start}
.venn{position:relative;height:130px;width:220px}
.vc{position:absolute;top:10px;width:110px;height:110px;border-radius:50%;box-sizing:border-box;display:flex;flex-direction:column;justify-content:center;font-size:10.5px;color:#646b67}
.vc b{font-size:18px;color:#141816}
.vs{left:0;background:rgba(37,99,217,.14);border:1.5px solid #2563d9;align-items:flex-start;padding-left:22px}
.vd{left:90px;background:rgba(212,86,26,.12);border:1.5px solid #d4561a;align-items:flex-end;padding-right:22px}
.vx{position:absolute;left:90px;top:10px;width:20px;height:110px;display:flex;flex-direction:column;align-items:center;justify-content:center;font-size:9px;color:#646b67}
.vx b{font-size:14px;color:#141816}
.ex-head{margin-top:6px}
.ex-end{height:16px}
.ex-meta{margin-bottom:8px;color:#646b67;font-size:11.5px}
.verdict{display:flex;flex-direction:column;gap:4px;margin-top:10px;padding:10px 12px;border-radius:10px;border:1px solid #e3e5e4;font-size:11.5px}
.verdict .tp,.verdict .tbd{align-self:flex-start;padding:1px 8px;border-radius:6px;font:600 10.5px/1.6 'Plus Jakarta Sans',system-ui,sans-serif}
.verdict .tp{color:#fff;background:#1d7a4b}
.verdict .tbd{color:#646b67;border:1.5px dashed #c9ccca}
.covrow{display:grid;grid-template-columns:170px 1fr 44px;align-items:center;gap:10px;font-size:11.5px}
.covrow b{text-align:right}
.cov{height:9px;border-radius:4px;background:#e9ebea;overflow:hidden}
.cov i{background:#d4561a}
.mbox{display:flex;flex-direction:column;gap:2px;padding:16px;border-radius:12px;background:#2b2442;color:#fff;margin:14px 0}
.mb-k{font-size:11px;opacity:.75;text-transform:uppercase;letter-spacing:.05em}
.mb-score{font:700 32px/1.1 'Plus Jakarta Sans',system-ui,sans-serif}
.apx{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.apx .card{padding:14px;border-radius:12px;border:1px solid #e3e5e4;font-size:11.5px}
.apx h3{margin-top:0}
.src{font-weight:400;font-size:10px;color:#8a918d}
.cmd{margin-top:4px;padding:4px 6px;border-radius:6px;background:#f6f7f6;font:10px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;color:#3d4440;overflow-wrap:anywhere}
.code{margin-top:10px;padding:10px 0;border-radius:10px;background:#f6f7f6;border:1px solid #e3e5e4}
.cl{display:flex;gap:10px;padding:0 12px;font:10.5px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.cl .ln{flex:none;width:30px;text-align:right;color:#8a918d}
.cl.vuln{background:#fde8ec;box-shadow:inset 3px 0 0 #cf2d4c}
.taint-g{padding:14px;border-radius:12px;background:#f7f8f7;display:flex;justify-content:center}
.tb tr.hit td{background:#fde8ec;color:#a3122f;font-weight:600}
.tb.pkg .cov{width:140px}
.covrow+.tb{margin-top:12px}
.formula{margin-top:8px;padding:7px 10px;border-radius:8px;background:#f6f7f6;font:11px ui-monospace,SFMono-Regular,Menlo,monospace}
@media print{
  @page{size:A4;margin:0}
  body{background:#fff}
  .doc{display:block;padding:0}
  .page{width:210mm;height:297mm;box-shadow:none;break-after:page;page-break-after:always}
  .page:last-child{break-after:auto;page-break-after:auto}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
}`,R=window.__SE_DATA__,z=new Map(R.sources.map(([e,t])=>[R.report.findings[e],t])),B=F({project:R.project,report:R.report,mutation:null,tools:R.tools,exploits:l(R.report.findings),student:R.student,date:new Date,sources:z});document.open(),document.write(B),document.close()})();