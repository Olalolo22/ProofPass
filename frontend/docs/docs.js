(function(){
var root=document.documentElement;
var tb=document.getElementById('theme');
if(tb)tb.addEventListener('click',function(){var d=root.getAttribute('data-theme')==='dark'?'light':'dark';root.setAttribute('data-theme',d);try{localStorage.setItem('pp-theme',d);}catch(e){}});
var side=document.getElementById('side'),mb=document.getElementById('menu');
if(mb&&side){mb.addEventListener('click',function(){var o=side.classList.toggle('open');mb.setAttribute('aria-expanded',o);});
side.addEventListener('click',function(e){if(e.target.closest('a'))side.classList.remove('open');});}
document.querySelectorAll('.prose pre').forEach(function(pre){
var b=document.createElement('button');b.className='copy';b.type='button';b.textContent='Copy';
b.addEventListener('click',function(){var t=pre.querySelector('code').innerText;(navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(function(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy';},1500);},function(){b.textContent='Press Ctrl+C';});});
pre.appendChild(b);});
var tocLinks=[].slice.call(document.querySelectorAll('.toc a'));
if(tocLinks.length&&'IntersectionObserver' in window){
var map={};tocLinks.forEach(function(a){map[a.getAttribute('href').slice(1)]=a;});
var io=new IntersectionObserver(function(es){es.forEach(function(e){if(e.isIntersecting){tocLinks.forEach(function(a){a.classList.remove('on');});var a=map[e.target.id];if(a)a.classList.add('on');}});},{rootMargin:'-80px 0px -70% 0px'});
document.querySelectorAll('.prose h2[id],.prose h3[id]').forEach(function(h){io.observe(h);});}
var input=document.getElementById('q'),box=document.getElementById('results'),index=null,sel=-1,loading=null;
function load(){if(index)return Promise.resolve(index);if(!loading)loading=fetch('/docs/search-index.json').then(function(r){return r.json();}).then(function(j){index=j;return j;});return loading;}
function esc(s){return s.replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
function run(){var q=input.value.trim().toLowerCase();if(!q){box.className='results';box.innerHTML='';return;}
load().then(function(idx){var terms=q.split(/\s+/);var hits=[];
idx.forEach(function(p){var t=p.title.toLowerCase(),x=p.text.toLowerCase(),score=0,ok=true;
terms.forEach(function(w){var s=0;if(t.indexOf(w)>-1)s+=10;if(p.group.toLowerCase().indexOf(w)>-1)s+=2;var n=x.split(w).length-1;if(n)s+=Math.min(n,10);if(!s)ok=false;score+=s;});
if(ok){var i=x.indexOf(terms[0]);var snip=i>-1?p.text.slice(Math.max(0,i-40),i+110):p.text.slice(0,120);hits.push({p:p,score:score,snip:snip});}});
hits.sort(function(a,b){return b.score-a.score;});hits=hits.slice(0,8);sel=-1;
box.innerHTML=hits.length?hits.map(function(h){return '<a href="'+h.p.url+'"><b>'+esc(h.p.title)+'</b><span>'+esc(h.snip)+'</span></a>';}).join(''):'<p>No pages match.</p>';
box.className='results on';});}
if(input){input.addEventListener('input',run);input.addEventListener('focus',function(){load();if(input.value)run();});
input.addEventListener('keydown',function(e){var items=[].slice.call(box.querySelectorAll('a'));
if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();if(!items.length)return;sel=(sel+(e.key==='ArrowDown'?1:-1)+items.length)%items.length;items.forEach(function(a,i){a.setAttribute('aria-selected',i===sel);});}
else if(e.key==='Enter'){var a=items[sel>-1?sel:0];if(a)location.href=a.getAttribute('href');}
else if(e.key==='Escape'){box.className='results';input.blur();}});
document.addEventListener('click',function(e){if(!e.target.closest('.search'))box.className='results';});
document.addEventListener('keydown',function(e){if(e.key==='/'&&!/input|textarea/i.test(document.activeElement.tagName)){e.preventDefault();input.focus();}});}
})();
