(() => {
    const pane=document.getElementById('hunting-library-pane'); if(!pane) return;
    const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const cleanTitle=value=>String(value||'').replace(/^\s*[A-Za-z]{0,2}\d{1,3}(?:[.)]|[-–:])\s+/, '');
    const base=location.protocol==='file:'?'http://127.0.0.1:9999':location.origin;
    const PAGE_SIZE=40;
    const DEFAULT_TYPE='Hunting query';
    const icon=name=>`<span class="material-symbols-outlined" aria-hidden="true">${name}</span>`;
    let repos=[], items=[], selected=null, poll=null, page=1, searchTimer=null, searchSeq=0;
    const selectedRepos=new Set(); // empty = all repositories
    const tab=(id,glyph,label,active='')=>`<button type="button" class="sigma-nav-tab ${active}" data-hl-tab="${id}">${icon(glyph)} <span>${label}</span></button>`;
    const filter=(id,aria,label)=>`<select class="sigma-filter-select" id="${id}" aria-label="${aria}"><option value="">${label}</option></select>`;
    pane.innerHTML=`<header class="page-header"><div class="page-header-main"><div class="page-header-title-row"><span class="material-symbols-outlined page-header-icon" data-nav-icon-tab="hunting-library" aria-hidden="true">target</span><h1 class="page-header-title">Threat Hunting Library</h1></div>
        <p class="page-header-description">Search, inspect, and convert native hunting queries for SIEM and EDR platforms.</p></div>
        <div class="page-header-actions"><button type="button" id="hl-sync-all" class="sigma-btn-sync">${icon('sync')} <span>Sync Repos</span></button></div></header>
      <div class="sigma-header-nav"><div class="mantis-tabs sigma-nav-tabs">${tab('explorer','checklist','Queries Explorer','active')}${tab('convert','swap_horiz','Convert Query')}${tab('manager','tune','Manager')}</div></div>
      <div class="sigma-content-area">
        <div id="hl-status" class="hd-alert" role="status" hidden></div>

        <div class="sigma-view active" id="hl-view-explorer">
          <div class="sigma-explorer-toolbar">
            <div class="sigma-repos-filter-bar" id="hl-repo-pills"></div>
            <div class="sigma-filters-inputs-row">
              <div class="sigma-search-wrap">${icon('search')}<input id="hl-q" class="sigma-search-input" placeholder="Search query, title, malware, behavior, or ATT&CK ID..." aria-label="Search hunting queries"></div>
              ${filter('hl-language','Format or language','All Formats')}${filter('hl-platform','Platform','All Platforms')}${filter('hl-category','Category','All Categories')}${filter('hl-framework','Framework','All Frameworks')}${filter('hl-entry-type','Entry type','All Types')}
            </div>
          </div>
          <div id="hl-results" class="sigma-rules-grid hd-even-grid hd-grid-4"></div>
          <div class="sigma-pagination-bar" id="hl-pagination" style="display:none"><span class="sigma-pagination-info"></span><div class="sigma-pagination-controls"></div></div>
        </div>

        <div class="sigma-view" id="hl-view-convert">
          <div class="sigma-convert-header-bar" id="hl-convert-bar">
            <div class="hd-convert-fields">
              <label for="hl-source">From <select id="hl-source" class="sigma-filter-select"><option value="">Select source platform</option></select></label>
              <label for="hl-target">To <select id="hl-target" class="sigma-filter-select"><option value="">Select target platform</option></select></label>
            </div>
            <button type="button" id="hl-run-converter" class="sigma-btn-primary">${icon('swap_horiz')} Convert Query</button>
          </div>
          <div id="hl-converter-status" class="hd-alert" role="status" aria-live="polite" hidden></div>
          <div class="sigma-convert-workspace">
            <div class="sigma-convert-pane"><div class="sigma-pane-bar"><label class="sigma-pane-title" for="hl-native-input">Original Query</label></div>
              <textarea id="hl-native-input" class="sigma-editor-area" spellcheck="false" placeholder="Paste a SIEM or EDR hunting query, or open one from Queries Explorer..."></textarea></div>
            <div class="sigma-convert-pane"><div class="sigma-pane-bar"><label class="sigma-pane-title" for="hl-native-output">Converted Query</label><button type="button" id="hl-copy-output" class="sigma-btn-secondary" disabled>${icon('content_copy')} Copy</button></div>
              <textarea id="hl-native-output" class="sigma-editor-area" spellcheck="false" readonly placeholder="The converted query appears here. Check fields and syntax against your own environment before running it."></textarea></div>
          </div>
        </div>

        <div class="sigma-view" id="hl-view-manager">
          <div class="sigma-panel sgm-panel">
            <div class="sigma-panel-header sgm-head"><h3>${icon('database')} Query Repositories</h3><span id="hl-running" class="hd-muted"></span></div>
            <form id="hl-add-form" class="sgm-add-form"><input id="hl-add" placeholder="owner/repo or public GitHub URL" aria-label="Add public repository" required><button class="sigma-btn-primary">${icon('add')} Add Repository</button></form>
            <div id="hl-repos" class="sgm-list"></div>
          </div>
        </div>
      </div>

      <div id="hl-detail"><div class="sigma-modal-box" role="dialog" aria-modal="true" aria-labelledby="hl-detail-title">
        <div class="sigma-modal-topbar"><div class="sigma-modal-topbar-left"><span class="material-symbols-outlined" style="color:#FFCC00" aria-hidden="true">target</span><h3 id="hl-detail-title"></h3><span id="hl-detail-language" class="sigma-badge status"></span></div>
          <button id="hl-close" class="sigma-btn-close-modal" type="button" title="Close" aria-label="Close query details">${icon('close')}</button></div>
        <div class="sigma-modal-split-body"><aside class="sigma-modal-left-meta dark-scroll" id="hl-detail-meta"></aside>
          <div class="sigma-modal-right-code"><div class="sigma-code-toolbar"><span class="hd-code-label">${icon('code')} <span id="hl-code-label"></span></span>
            <div class="hd-pane-actions"><button id="hl-copy" type="button" class="sigma-btn-secondary">${icon('content_copy')} Copy</button><button id="hl-case" type="button" class="sigma-btn-secondary">${icon('add')} Add to Case</button><button id="hl-convert" type="button" class="sigma-btn-secondary">${icon('swap_horiz')} Convert Query</button></div></div>
            <div class="sigma-modal-code-stack"><pre class="sigma-modal-code-pre dark-scroll" tabindex="0"><code id="hl-code"></code></pre></div></div></div>
      </div></div>`;
    const $=id=>document.getElementById(id);
    async function api(path, options){const res=await fetch(base+'/api/hunting-library'+path,options);let data;try{data=await res.json()}catch(_){throw Error('Invalid server response')}if(!res.ok)throw Error(data.detail||`HTTP ${res.status}`);return data}
    const post=(path,body={})=>api(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const showMessage=(id,msg,kind)=>{const box=$(id);box.textContent=msg;box.className='hd-alert '+kind;box.hidden=!msg};
    const setStatus=(msg,error=false)=>showMessage('hl-status',msg,error?'error':'info');
    const converterStatus=(msg,kind='info')=>showMessage('hl-converter-status',msg,kind===true?'error':kind);
    let platforms=[], converterGeneration=0;

    function showTab(id){
        pane.querySelectorAll('[data-hl-tab]').forEach(b=>b.classList.toggle('active',b.dataset.hlTab===id));
        pane.querySelectorAll('.sigma-view').forEach(v=>v.classList.toggle('active',v.id==='hl-view-'+id));
        window.dispatchEvent(new Event('mantis:subtab'));
        if(id==='convert'){window.MantisAIGate?.refresh();if(!platforms.length)loadConverterOptions()}
        if(id==='manager')loadRepos();
    }
    pane.querySelectorAll('[data-hl-tab]').forEach(b=>b.onclick=()=>showTab(b.dataset.hlTab));

    function inferSource(language,platform){
        const lang=String(language||'').toUpperCase(), name=String(platform||'');
        if(/Splunk/i.test(name)||lang==='SPL')return 'splunk';
        if(/Defender/i.test(name))return 'defender';
        if(/SentinelOne/i.test(name))return 'sentinelone_dv';
        if(/Sentinel/i.test(name))return 'sentinel';
        if(/CrowdStrike/i.test(name))return 'crowdstrike';
        if(/QRadar/i.test(name)||lang==='AQL')return 'qradar';
        if(/Chronicle|SecOps/i.test(name)||lang.startsWith('YARA-L'))return 'secops';
        if(/Sumo Logic/i.test(name))return 'sumologic';
        if(/CloudWatch/i.test(name))return 'cloudwatch';
        if(lang==='EQL')return 'elastic_eql';
        if(lang==='PPL')return 'elastic_ppl';
        if(/Elastic/i.test(name)&&lang==='KQL')return 'elastic_kql';
        if(/Elastic/i.test(name)&&/DSL/i.test(lang))return 'elastic_dsl';
        return '';
    }
    async function loadConverterOptions(){
        try{
            platforms=await api('/platforms');
            for(const id of ['hl-source','hl-target']){
                const select=$(id),old=select.value;
                select.replaceChildren(new Option('Select '+(id==='hl-source'?'source':'target')+' platform',''),
                    ...platforms.map(p=>new Option(p.name+' · '+p.language,p.id)));
                select.value=old;
            }
        }catch(e){converterStatus(e.message,true)}
    }
    // Opens the Convert Query tab with a query from the library.
    async function openConverter(query,language,platform){
        const input=$('hl-native-input');
        if(input.value.trim()&&input.value!==query&&!confirm('Replace the query currently in the converter?'))return;
        closeDetail();
        input.value=query;
        invalidateConversion();
        const generation=converterGeneration;
        showTab('convert');
        await loadConverterOptions();
        if(generation!==converterGeneration)return;
        const candidate=inferSource(language,platform);
        $('hl-source').value=platforms.some(p=>p.id===candidate)?candidate:'';
        if(!$('hl-target').value||$('hl-target').value===candidate)$('hl-target').value=platforms.find(p=>p.id!==candidate)?.id||'';
        if(platforms.length&&!candidate)converterStatus('Source platform is uncertain. Select the correct platform before converting.');
    }
    const invalidateConversion=()=>{converterGeneration++;$('hl-native-output').value='';$('hl-copy-output').disabled=true;converterStatus('')};
    $('hl-native-input').oninput=invalidateConversion;
    for(const id of ['hl-source','hl-target']){
        $(id).addEventListener('change',invalidateConversion);
    }
    $('hl-run-converter').onclick=async()=>{
        const query=$('hl-native-input').value,source=$('hl-source').value,target=$('hl-target').value;
        if(!query.trim()||!source||!target){converterStatus('Enter a query and select both platforms.',true);return}
        if(source===target){converterStatus('Choose a different target platform.',true);return}
        const generation=converterGeneration,button=$('hl-run-converter');button.disabled=true;$('hl-native-output').value='';$('hl-copy-output').disabled=true;converterStatus('Converting query...');
        try{
            const data=await post('/convert',{query,source,target});
            if(generation!==converterGeneration)return;
            if(!data.revised_query)throw Error('Conversion returned no query');
            $('hl-native-output').value=data.revised_query;
            $('hl-copy-output').disabled=false;
            converterStatus('Conversion complete. Verify fields and syntax against your environment.','ok');
        }catch(e){if(generation===converterGeneration)converterStatus(e.message,true)}finally{button.disabled=false;window.MantisAIGate?.refresh()}
    };
    $('hl-copy-output').onclick=async()=>{
        try{await navigator.clipboard.writeText($('hl-native-output').value);converterStatus('Converted query copied.','ok')}
        catch(e){converterStatus('Copy failed: '+e.message,true)}
    };
    const canManage=()=>!window.MantisAuth?.getUser?.()||window.MantisAuth.isAdmin(); // everyone uses the same repositories
    const openHistory=new Map(); // repository -> history rows shown in the Manager

    function repoRow(r){
        const facts=[r.license||'License unknown',r.subpath?'/'+r.subpath:'',r.pinned_ref?'pinned to '+r.pinned_ref.slice(0,8):'',r.state==='complete'&&r.last_sync?'synced '+r.last_sync.slice(0,10):r.state].filter(Boolean).map(esc).join(' · ');
        const history=openHistory.get(r.name);
        return `<div data-repo="${esc(r.name)}"><div class="sgm-row">
            <div class="sgm-row-main"><div class="sgm-row-title"><a href="https://github.com/${esc(r.name)}" target="_blank" rel="noopener noreferrer">${esc(r.name)}</a></div>
              <div class="sgm-row-sub" title="${facts}">${facts}</div></div>
            <span class="sgm-row-count">${Number(r.count||0).toLocaleString()} entries</span>
            <div class="sgm-row-actions">
              <button type="button" class="sgm-icon-btn" data-action="history" aria-expanded="${Boolean(history)}" title="Synchronization history" aria-label="Synchronization history for ${esc(r.name)}">${icon('history')}</button>
              ${canManage()?`<button type="button" class="sgm-icon-btn" data-action="sync" title="Synchronize" aria-label="Synchronize ${esc(r.name)}" ${r.state==='running'?'disabled':''}><span class="material-symbols-outlined ${r.state==='running'?'mantis-spin':''}" aria-hidden="true">sync</span></button>
              <button type="button" class="sgm-icon-btn danger" data-action="remove" title="Remove" aria-label="Remove ${esc(r.name)}">${icon('delete')}</button>`:''}</div></div>
            ${r.error?`<div class="hd-alert error">Last synchronization failed: ${esc(r.error)}</div>`:''}
            ${history?`<div class="hd-history">${history.length?`<table><thead><tr><th>Finished</th><th>Result</th><th>Details</th></tr></thead><tbody>${history.map(h=>`<tr><td>${esc((h.finished||'').slice(0,16).replace('T',' '))}</td><td>${esc(h.state)}</td><td>${esc(h.detail)}</td></tr>`).join('')}</tbody></table>`:'No synchronization history yet.'}</div>`:''}</div>`;
    }

    async function loadRepos(){
        try {
            repos=await api('/repos');
            $('hl-repos').innerHTML=repos.map(repoRow).join('')||'<div class="sgm-empty">'+(canManage()?'No repositories. Add one above.':'No repositories. An administrator can add them.')+'</div>';
            const names=new Set(repos.map(r=>r.name));
            [...selectedRepos].forEach(n=>{if(!names.has(n))selectedRepos.delete(n)});
            window.renderRepoFilter($('hl-repo-pills'),repos.map(r=>({id:r.name,name:r.name,count:r.count})),selectedRepos,restartSearch);
            $('hl-sync-all').hidden=$('hl-add-form').hidden=!canManage();
            const busy=repos.filter(r=>r.state==='running').length;
            $('hl-running').textContent=busy?`Synchronizing ${busy} ${busy===1?'repository':'repositories'}...`:'';
            $('hl-sync-all').disabled=busy>0;
            $('hl-sync-all').lastElementChild.textContent=busy?'Syncing...':'Sync Repos';
            clearTimeout(poll);
            if(busy)poll=setTimeout(async()=>{await loadRepos();await loadQueries(true)},4000);
            else if(syncing){syncing=false;setStatus('')}
        }catch(e){setStatus(e.message,true)}
    }
    let syncing=false;

    function populate(id,values,label){
        const select=$(id),value=select.value;
        select.replaceChildren(new Option(label,''),...(values||[]).map(v=>new Option(v,v)));
        select.value=value;
    }

    const allMitre=q=>[...new Set(q.sources.flatMap(s=>s.mitre||[]))];

    function queryCard(q,i){
        const source=q.sources[0]||{}, type=q.entry_type||DEFAULT_TYPE, extra=q.sources.length-1;
        const title=cleanTitle(source.title)||'Untitled entry', desc=(source.description||'').trim();
        // Entries are hunting queries unless labelled otherwise.
        const tags=[type===DEFAULT_TYPE?'':type,q.framework,...allMitre(q).slice(0,3)].filter(Boolean);
        return `<article class="sigma-rule-card" data-index="${i}"><div>
            <div class="sigma-card-top"><h4 class="sigma-rule-card-title" title="${esc(title)}">${esc(title)}</h4><div class="sigma-card-badges"><span class="sigma-badge status">${esc(q.language)}</span></div></div>
            <p class="sigma-rule-card-desc ${desc?'':'hd-mono'}">${esc(desc||q.query.slice(0,180))}</p>
            <div class="sigma-card-meta-row"><span class="sigma-card-logsource">${icon('desktop_windows')} ${esc(q.platform||'Platform not specified')}</span><span class="sigma-card-logsource">${esc(q.category||'Uncategorized')}</span></div>
            ${tags.length?`<div class="sigma-card-tags">${tags.map(t=>`<span class="sigma-card-tag">${esc(t)}</span>`).join('')}</div>`:''}</div>
            <div class="sigma-card-footer"><span class="hd-clip" title="${esc(q.sources.map(s=>s.repo).join(', '))}">${icon('layers')} ${esc(source.repo||'Unknown source')}${extra>0?` +${extra}`:''}</span>
            <button type="button" class="sigma-card-inspect-btn" title="Inspect query" aria-label="Inspect ${esc(title)}">${icon('arrow_forward')}</button></div></article>`;
    }

    const empty=(glyph,title,text)=>`<div class="hd-empty">${icon(glyph)}<h3>${title}</h3><p>${esc(text)}</p></div>`;
    const restartSearch=()=>{page=1;return loadQueries()};

    async function loadQueries(silent=false){
        const seq=++searchSeq;
        if(!silent&&!items.length)$('hl-results').innerHTML='<div class="hd-empty"><span class="material-symbols-outlined mantis-spin" aria-hidden="true">progress_activity</span><p>Loading queries...</p></div>';
        const params=new URLSearchParams({
            q:$('hl-q').value.trim(),
            language:$('hl-language').value,
            platform:$('hl-platform').value,
            framework:$('hl-framework').value,
            entry_type:$('hl-entry-type').value,
            category:$('hl-category').value,
            repo:[...selectedRepos].join(','),
            limit:String(PAGE_SIZE),
            offset:String((page-1)*PAGE_SIZE),
        });
        let total=0;
        try {
            const data=await api('/queries?'+params);
            if(seq!==searchSeq)return;
            ({items,total}=data);
            populate('hl-language',data.facets.language,'All Formats');
            populate('hl-platform',data.facets.platform,'All Platforms');
            populate('hl-framework',data.facets.framework,'All Frameworks');
            populate('hl-entry-type',data.facets.entry_type,'All Types');
            populate('hl-category',data.facets.category,'All Categories');
            $('hl-results').innerHTML=items.map(queryCard).join('')||empty('folder_open','No Queries Found','Adjust the search or filters, or synchronize a repository in Manager.');
        }catch(e){
            if(seq!==searchSeq)return;
            items=[];
            $('hl-results').innerHTML=empty('error','Search Failed',e.message);
        }
        window.renderPager($('hl-pagination'),{page,pageSize:PAGE_SIZE,total,noun:'unique entries',onGo:p=>{page=p;loadQueries();pane.scrollTop=0}});
    }

    function detail(index){
        const q=selected=items[index]; if(!q)return;
        const src=q.sources[0]||{}, type=q.entry_type||DEFAULT_TYPE, isReference=type==='Reference resource';
        const refs=[...new Set(q.sources.flatMap(s=>s.references||[]).filter(u=>/^https?:\/\//i.test(u)))];
        const section=(label,html)=>`<div class="sigma-meta-section"><div class="sigma-meta-label">${label}</div><div class="sigma-meta-val">${html}</div></div>`;
        const basis={verified:'from source',inferred:'inferred'};
        const fact=(label,value,from)=>section(label,esc(value||'Not specified')+(value&&basis[from]?` <span class="hd-muted">(${basis[from]})</span>`:''));
        const tags=list=>`<div class="sigma-card-tags">${list.map(t=>`<span class="sigma-card-tag">${esc(t)}</span>`).join('')}</div>`;
        const link=(url,text)=>`<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>`;
        const sources=q.sources.map(s=>{
            const facts=[s.author&&'Author: '+s.author,s.updated&&'Repository updated '+s.updated.slice(0,10),'License: '+(repos.find(r=>r.name===s.repo)?.license||'unknown'),s.tags&&'Tags: '+s.tags].filter(Boolean);
            return `<div class="hd-source"><strong>${esc(s.repo)}</strong><div class="hd-mono">${/^https:\/\/github\.com\//i.test(s.url||'')?link(s.url,s.path):esc(s.path)}</div>${facts.map(f=>`<div class="hd-muted">${esc(f)}</div>`).join('')}</div>`;
        }).join('');
        $('hl-detail-title').textContent=cleanTitle(src.title)||'Untitled entry';
        $('hl-detail-language').textContent=q.language;
        $('hl-detail-meta').innerHTML=(src.description?section('Description',esc(src.description)):'')
            +fact('Platform',q.platform,q.platform_basis)+fact('Category',q.category,q.category_basis)
            +section('Entry Type',esc(type))+(q.framework?section('Framework',esc(q.framework)):'')
            +fact('Required Telemetry',q.telemetry,q.telemetry_basis)
            +(allMitre(q).length?section('ATT&amp;CK',tags(allMitre(q))):'')
            +section(`Source Attribution (${q.sources.length})`,sources)
            +(refs.length?section('References',`<div class="hd-links">${refs.map(u=>link(u,u)).join('')}</div>`):'');
        $('hl-code-label').textContent=isReference?'REFERENCE SUMMARY':'QUERY SOURCE';
        const code=$('hl-code');
        code.className='';
        delete code.dataset.highlighted;
        code.textContent=q.query;
        if(!isReference&&window.hljs){try{window.hljs.highlightElement(code)}catch(_){ /* plain text is still readable */ }}
        $('hl-convert').style.display=isReference?'none':'';
        $('hl-detail').classList.add('active');
        code.parentElement.scrollTop=0;
        $('hl-detail-meta').scrollTop=0;
        $('hl-close').focus();
        window.MantisAIGate?.apply();
    }
    function closeDetail(){
        if(!$('hl-detail').classList.contains('active'))return;
        $('hl-detail').classList.remove('active');
        pane.querySelector(`#hl-results [data-index="${items.indexOf(selected)}"] button`)?.focus();
    }
    $('hl-copy').onclick=async()=>{
        const label=$('hl-copy').lastChild;
        try{await navigator.clipboard.writeText(selected.query);label.textContent=' Copied'}catch(_){label.textContent=' Copy failed'}
        setTimeout(()=>{label.textContent=' Copy'},1800);
    };
    $('hl-case').onclick=()=>{
        const q=selected,s=q.sources[0]||{},T=window.CaseTools,title=$('hl-detail-title').textContent;
        T.addToCase({open:'evidence',onOpen:closeDetail,items:[T.evidenceItem({kind:'detection_rule',title,source:`Threat Hunting Library, ${s.repo||'unknown source'}`,record_id:`hunting:${s.repo||''}/${s.path||title}`,url:s.url,snapshot:Object.fromEntries(Object.entries({description:s.description,language:q.language,platform:q.platform,query:q.query}).filter(([,v])=>v))})]});
    };
    $('hl-convert').onclick=()=>openConverter(selected.query,selected.language,selected.platform);
    $('hl-results').onclick=e=>{const card=e.target.closest('[data-index]');if(card)detail(Number(card.dataset.index))};
    $('hl-close').onclick=closeDetail;
    $('hl-detail').onclick=e=>{if(e.target===$('hl-detail'))closeDetail()};
    $('hl-detail').onkeydown=e=>{
        if(e.key==='Escape'){e.preventDefault();closeDetail();return}
        if(e.key!=='Tab')return;
        const controls=[...$('hl-detail').querySelectorAll('button:not([disabled]),a[href],[tabindex="0"]')].filter(x=>x.offsetParent);
        if(e.shiftKey&&document.activeElement===controls[0]){e.preventDefault();controls.at(-1).focus()}
        else if(!e.shiftKey&&document.activeElement===controls.at(-1)){e.preventDefault();controls[0].focus()}
    };
    $('hl-q').oninput=()=>{clearTimeout(searchTimer);searchTimer=setTimeout(restartSearch,300)};
    $('hl-q').onkeydown=e=>{if(e.key==='Enter'){clearTimeout(searchTimer);restartSearch()}};
    ['hl-language','hl-platform','hl-framework','hl-entry-type','hl-category'].forEach(id=>$(id).onchange=restartSearch);

    const startedSync=async msg=>{syncing=true;window.showStartupProgress?.();setStatus(msg);await loadRepos()};
    $('hl-add-form').onsubmit=async e=>{e.preventDefault();try{const data=await post('/repos',{repo:$('hl-add').value});$('hl-add').value='';await post('/repos/'+data.repo+'/sync');await startedSync(`${data.repo} added. Synchronization started.`)}catch(err){setStatus(err.message,true);loadRepos()}};
    $('hl-sync-all').onclick=async()=>{try{await post('/sync');await startedSync('Synchronization started.')}catch(e){setStatus(e.message,true)}};
    $('hl-repos').onclick=async e=>{
        const btn=e.target.closest('[data-action]');if(!btn)return;
        const repo=btn.closest('[data-repo]').dataset.repo;
        try{
            if(btn.dataset.action==='remove'){
                if(!confirm(`Remove ${repo} and its source references?`))return;
                await api('/repos/'+repo,{method:'DELETE'});openHistory.delete(repo);setStatus(`${repo} removed.`);await loadRepos();await restartSearch();
            }else if(btn.dataset.action==='sync'){await post('/repos/'+repo+'/sync');await startedSync(`Synchronizing ${repo}...`)}
            else{if(!openHistory.delete(repo))openHistory.set(repo,await api('/repos/'+repo+'/history'));await loadRepos()}
        }catch(err){setStatus(err.message,true)}
    };
    window.MantisAIGate?.apply();
    window.initHuntingLibrary=async()=>{await loadRepos();await loadQueries()};
})();
