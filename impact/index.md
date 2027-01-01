---
title: Impact
nav_title: Impact
description: "Takedowns and victim actions that hosts, registrars, platforms, CERTs and victims reported back after a Hunter's Ledger disclosure, and the vulnerabilities vendors fixed."
layout: page
hl_idx: list
permalink: /impact/
position: 2.95
---

{% capture _desc %}When an investigation turns up live attacker infrastructure or an organisation that has been hit, I report it: to the hosting provider, registrar or platform, to the national CERT, or to the victim's own security team. These are the actions recipients reported back to me, plus any my own case records show. Not every investigation becomes a published report, and the cards below include actions from cases I only ever reported privately. Most of my reports get no reply, so this is only what made it back to me. Vulnerabilities I reported that the vendor has since fixed are <a href="#vulnerabilities-fixed">counted separately below</a>.{% endcapture %}
{% include index-header.html accent="#fbbf24" label="Impact" title="Takedowns &amp; Victim Actions" desc=_desc %}

{%- assign entries = site.data.impact_entries.entries | sort: "date" | reverse -%}
{%- assign n_infra = 0 -%}{%- assign n_victim = 0 -%}{%- assign n_cert = 0 -%}
{%- for e in entries -%}
  {%- assign c = e.count | default: 1 -%}
  {%- if e.category == "attacker-infrastructure" %}{% assign n_infra = n_infra | plus: c %}{% endif -%}
  {%- if e.category == "victim-action" %}{% assign n_victim = n_victim | plus: c %}{% endif -%}
  {%- if e.category == "cert-action" %}{% assign n_cert = n_cert | plus: c %}{% endif -%}
{%- endfor -%}

{% assign vr = site.data.vuln_reports %}
{% if vr %}<p class="hl-kpi-label">Takedowns and victim actions</p>{% endif %}
<div class="hl-d-kpis" style="--fc: 4;">
  <div class="hl-d-kpi" style="--kc:#fbbf24;"><span class="hl-d-kpi__n">{{ site.data.impact.actions_reported }}</span><span class="hl-d-kpi__cap">Actions in total</span></div>
  <div class="hl-d-kpi" style="--kc:#f87171;"><span class="hl-d-kpi__n">{{ n_infra }}</span><span class="hl-d-kpi__cap">Attacker infrastructure actions</span></div>
  <div class="hl-d-kpi" style="--kc:#4ade80;"><span class="hl-d-kpi__n">{{ n_victim }}</span><span class="hl-d-kpi__cap">Victim actions</span></div>
  <div class="hl-d-kpi" style="--kc:#58a6ff;"><span class="hl-d-kpi__n">{{ n_cert }}</span><span class="hl-d-kpi__cap">CERT actions</span></div>
</div>

{% if vr %}
<p class="hl-kpi-label">Vulnerability research</p>
<div class="hl-d-kpis" style="--fc: 4;" data-vuln-kpis>
  <div class="hl-d-kpi" style="--kc:#a78bfa;"><span class="hl-d-kpi__n">{{ vr.submitted }}</span><span class="hl-d-kpi__cap">Reports submitted</span></div>
  <div class="hl-d-kpi" style="--kc:#4ade80;"><span class="hl-d-kpi__n">{{ vr.accepted }}</span><span class="hl-d-kpi__cap">Accepted by the vendor</span></div>
  <div class="hl-d-kpi" style="--kc:#fbbf24;"><span class="hl-d-kpi__n">{{ vr.duplicates }}</span><span class="hl-d-kpi__cap">Duplicates, already known</span></div>
  <div class="hl-d-kpi" style="--kc:#58a6ff;"><span class="hl-d-kpi__n">{{ vr.cves_credited }}</span><span class="hl-d-kpi__cap">CVEs credited to me</span></div>
</div>
<p class="hl-actor__muted hl-kpi-note">Since November 2026. Another {{ vr.open }} reports are waiting for a decision and {{ vr.not_vulnerability }} were judged not to be a vulnerability.</p>
{% endif %}

<div class="hl-filter hl-d-cons" data-listing-filter data-pagefind-ignore style="--acc: #fbbf24;">
  <div class="hl-d-srch">
    <div class="hl-d-search">{% include d-icon.html name="search" %}<input class="hl-filter__search" type="text" placeholder="Search actions…" aria-label="Filter actions" autocomplete="off"></div>
    <button type="button" class="hl-d-ftog" aria-expanded="false" aria-controls="hl-d-facets">Filters <b data-ftog-n></b>{% include d-icon.html name="chev" %}</button>
  </div>
  <div class="hl-d-facets" id="hl-d-facets">
    <div class="hl-d-frow"><b class="hl-d-frow__k">Filter</b>
    <div class="hl-filter__chips">
    <button type="button" class="hl-chip-btn is-on" data-tag="">All</button>
    <button type="button" class="hl-chip-btn" data-tag="attacker-infrastructure">Attacker infrastructure</button>
    <button type="button" class="hl-chip-btn" data-tag="victim-action">Victim actions</button>
    <button type="button" class="hl-chip-btn" data-tag="cert-action">CERT actions</button>
    </div></div>
  </div>
  <div class="hl-filter__count" data-filter-count></div>
  <div class="hl-filter__empty" data-filter-empty hidden>Nothing matches that filter. <button type="button" class="hl-filter__reset" data-filter-reset>Clear filters</button></div>
</div>

<div class="hl-grid" data-filter-grid data-pagefind-ignore>
{%- assign accents = "#f87171,#fbbf24,#4ade80,#58a6ff,#a78bfa,#f472b6,#2dd4bf,#fb923c" | split: "," -%}
{%- for e in entries -%}
  {%- assign c = e.count | default: 1 -%}
  {%- assign ai = forloop.index0 | modulo: accents.size -%}{%- assign accent = accents[ai] -%}
  {%- if e.category == "attacker-infrastructure" %}{% assign bar = "high" %}{% assign label = "Attacker infrastructure" %}{% elsif e.category == "victim-action" %}{% assign bar = "low" %}{% assign label = "Victim action" %}{% else %}{% assign bar = "med" %}{% assign label = "CERT action" %}{% endif -%}
  {%- if e.report_url %}<a href="{{ e.report_url | relative_url }}"{% else %}<div{% endif %} class="hl-card hl-catalog-card hl-impact-card" style="--ia: {{ accent }};"
     data-title="{{ e.title | append: ' ' | append: e.description | append: ' ' | append: e.recipient | downcase | escape }}"
     data-tags="{{ e.category }}">
    <div class="hl-card__inner">
      <div class="hl-card__bar" style="background: {{ accent }};"></div>
      <div>
        <div class="hl-card__meta hl-impact-card__meta">{{ label }} &middot; {{ e.date | append: "-01" | date: "%b %Y" }}{% if c > 1 %} &middot; {{ c }} actions{% endif %}</div>
        <div class="hl-card__title hl-impact-card__title">{{ e.title }}</div>
        <p class="hl-impact-card__desc">{{ e.description }}</p>
        <div class="hl-card__meta">{% if e.verified == "record" %}From my case records, no reply on file{% else %}Reported by {{ e.recipient }}{% endif %}{% if e.verified == "checked" %} &middot; confirmed by my own check{% endif %}{% if e.report_url %} &middot; read the report{% endif %}</div>
      </div>
    </div>
  {% if e.report_url %}</a>{% else %}</div>{% endif %}
{%- endfor -%}
</div>

<p class="hl-actor__muted">Each card is one action, or a group of identical actions from one round of reports, and says where it comes from: the recipient's word, my own check, or my case records alone. Victim actions are described in general terms only, with no organisation, sector or country, because the victims and the national CERTs that relayed my reports shared them in confidence. Most reports get no reply at all, and some of these actions may have had causes beyond my report.</p>

{%- assign vulns = site.data.vulns_fixed.entries | sort: "date" | reverse -%}
{%- assign n_vulns = 0 -%}
{%- for v in vulns -%}{%- assign n_vulns = n_vulns | plus: v.ids.size -%}{%- endfor -%}
{% if n_vulns > 0 %}
<h2 id="vulnerabilities-fixed">Vulnerabilities fixed</h2>
<p class="hl-actor__muted hl-kpi-note">Flaws I found and reported privately, which the vendor has fixed in a release and made public. They are not part of the takedown and victim action counts above. Reports still being worked on with a vendor are not listed.</p>

<div class="hl-grid" data-pagefind-ignore>
{%- for v in vulns -%}
  <a href="{{ v.report_url | relative_url }}" class="hl-card hl-catalog-card hl-impact-card" style="--ia: #a78bfa;">
    <div class="hl-card__inner">
      <div class="hl-card__bar" style="background: #a78bfa;"></div>
      <div>
        <div class="hl-card__meta hl-impact-card__meta">Vulnerability research &middot; {{ v.date | append: "-01" | date: "%b %Y" }} &middot; {{ v.ids.size }} {% if v.ids.size == 1 %}CVE{% else %}CVEs{% endif %} &middot; highest severity {{ v.severity }}</div>
        <div class="hl-card__title hl-impact-card__title">{{ v.title }}</div>
        <p class="hl-impact-card__desc">{{ v.description }}</p>
        <div class="hl-card__meta">{{ v.ids | join: ", " }} &middot; fixed in {{ v.product }} {{ v.fixed_in }}{% if v.verified == "checked" %} &middot; confirmed by my own check{% endif %} &middot; read the report</div>
      </div>
    </div>
  </a>
{%- endfor -%}
</div>
{% endif %}

<script defer src="{{ '/assets/js/listing-filter.js' | relative_url }}?v=19"></script>
<script defer src="{{ '/assets/js/index-console.js' | relative_url }}?v=1"></script>
