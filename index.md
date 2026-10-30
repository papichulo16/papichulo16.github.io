---
layout: default
title: Home
---

<div  class="center">
    <h1> Luis Abraham (papichulo16) </h1>
    <img src="/assets/img/luis.jpeg" alt="me" class="self-img">
    <p>This picture is ironic</p>
</div>

<p>I am a part time Vulnerability Researcher (full time during breaks) while studying Computer Science at Florida Institute of Technology.</p>

<p>I love working on low-level systems and low-level software like Operating Systems, Embedded Systems, Hypervisors, etc. Here are some of the things I do:</p>

<ul>
 <li> PWN (binary exploitation) and RE (reverse engineering)</li>
 <li> OS Development</li>
 <li> Embedded and Baseband VR</li>
 <li> VR on Low Level Network Stacks</li>
 <li> Hardware/Software Emulation</li>
 <li> Other cool things </li>
</ul>

<div class="center">
    <p>Check out my projects</p>
</div>

<div class="projects-grid">
{% assign sorted_projects = site.projects | sort: "order" %}
{% for p in sorted_projects %}
  <a class="project-card" href="{{ p.url }}">
    <h3>{{ p.title }}</h3>
    <p>{{ p.description }}</p>
  </a>
{% endfor %}
</div>
