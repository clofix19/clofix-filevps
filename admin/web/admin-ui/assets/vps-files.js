/* CloFix FileVPS — compact VPS root file explorer (terminal side panel). */
(function () {
  const $ = (id) => document.getElementById(id);
  let path = '';
  let bound = '';
  let editing = '';
  let busy = false;
  let loading = false;
  let entries = [];
  let selected = '';
  let listCache = Object.create(null); // path -> entries

  function msg(t) {
    const n = $('vps-files-message');
    if (n) n.textContent = t || '';
  }

  function id() {
    return (typeof selectedID !== 'undefined' && selectedID) || '';
  }

  function displayPath() {
    return '/' + (path || '');
  }

  function childPath(name) {
    const n = String(name || '').replace(/^\/+|\/+$/g, '').trim();
    if (!n || n.includes('..') || n.includes('\\')) throw new Error('Invalid name');
    return path ? path + '/' + n : n;
  }

  function fmtSize(n) {
    n = Number(n || 0);
    if (!n) return '';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (Math.round((n / 1024) * 10) / 10) + 'K';
    return (Math.round((n / 1048576) * 10) / 10) + 'M';
  }

  function fmtWhen(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    const hh = String(d.getHours()).padStart(2, '0');
    const mi = String(d.getMinutes()).padStart(2, '0');
    return `${mm}/${dd} ${hh}:${mi}`;
  }

  function makeIcon(kind) {
    const ico = document.createElement('span');
    ico.className = 'vps-fe-ico vps-fe-ico-' + (kind === 'folder' ? 'folder' : kind === 'symlink' ? 'link' : 'file');
    ico.setAttribute('aria-hidden', 'true');
    return ico;
  }

  let access = false;

  function setWorkspaceLayout() {
    const ws = document.querySelector('.vps-term-workspace');
    if (ws) ws.classList.toggle('has-files', !!access);
  }

  function findEntry(rel) {
    return entries.find((e) => e.path === rel);
  }

  function setSelected(rel) {
    selected = rel || '';
    $('vps-files-list')
      ?.querySelectorAll('.vps-fe-row')
      .forEach((row) => {
        row.classList.toggle('is-selected', row.dataset.path === selected);
      });
    syncSelectionActions();
  }

  function syncSelectionActions() {
    const e = findEntry(selected);
    const isFile = e && e.kind === 'file';
    const isFolder = e && e.kind === 'folder';
    const has = !!e;
    const set = (id, on) => {
      const b = $(id);
      if (b) b.disabled = !on;
    };
    set('vps-files-dl', isFile);
    set('vps-files-edit', isFile);
    set('vps-files-move', has);
    set('vps-files-del', has);
    set('vps-files-open', isFolder);
  }

  function renderList() {
    const list = $('vps-files-list');
    if (!list) return;
    list.replaceChildren();
    if ($('vps-files-path')) $('vps-files-path').textContent = displayPath();
    if (!entries.length) {
      const empty = document.createElement('div');
      empty.className = 'vps-fe-empty muted';
      empty.textContent = 'Empty folder';
      list.appendChild(empty);
      setSelected('');
      return;
    }
    const frag = document.createDocumentFragment();
    entries.forEach((entry) => {
      const row = document.createElement('div');
      row.className = 'vps-fe-row';
      row.dataset.path = entry.path;
      row.dataset.kind = entry.kind || 'file';
      row.tabIndex = 0;
      row.setAttribute('role', 'option');
      row.setAttribute('aria-label', entry.name);

      const ico = makeIcon(entry.kind);

      const name = document.createElement('span');
      name.className = 'vps-fe-name';
      name.textContent = entry.name;
      if (entry.kind === 'symlink') name.title = 'Symlink (not followed)';

      const meta = document.createElement('span');
      meta.className = 'vps-fe-meta';
      const size = entry.kind === 'folder' ? '' : fmtSize(entry.size);
      const when = fmtWhen(entry.modified);
      meta.textContent = [size, when].filter(Boolean).join(' · ');

      row.append(ico, name, meta);
      row.onclick = () => setSelected(entry.path);
      row.ondblclick = () => {
        setSelected(entry.path);
        if (entry.kind === 'folder') {
          path = entry.path;
          selected = '';
          refresh();
        } else if (entry.kind === 'file') openEditor(entry.path);
      };
      row.onkeydown = (ev) => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          row.ondblclick();
        }
      };
      frag.appendChild(row);
    });
    list.appendChild(frag);
    if (selected && findEntry(selected)) setSelected(selected);
    else setSelected('');
  }

  function sortEntries(list) {
    return (list || []).slice().sort((a, b) => {
      if (a.kind === 'folder' && b.kind !== 'folder') return -1;
      if (b.kind === 'folder' && a.kind !== 'folder') return 1;
      return String(a.name || '').localeCompare(String(b.name || ''));
    });
  }

  async function refresh(opts) {
    if (!access) return;
    const inst = id();
    if (!inst) return;
    const force = !!(opts && opts.force);
    if (loading && !force) return;
    const cached = listCache[path];
    if (cached && !force) {
      entries = cached;
      renderList();
      msg(entries.length ? `${entries.length} items` : '');
    } else if (!entries.length) {
      msg('Loading…');
    } else {
      msg('Updating…');
    }
    loading = true;
    try {
      const data = await api('GET', `/api/instances/${inst}/files?path=${encodeURIComponent(path)}`);
      entries = sortEntries(data.entries || []);
      listCache[path] = entries;
      renderList();
      msg(entries.length ? `${entries.length} items` : '');
    } catch (e) {
      if (!cached) {
        entries = [];
        renderList();
      }
      msg(e.message || 'Unable to list files');
    } finally {
      loading = false;
    }
  }

  async function download(rel) {
    await downloadAuthorized(
      `/api/instances/${id()}/file?path=${encodeURIComponent(rel)}`,
      rel.split('/').filter(Boolean).pop() || 'file',
      'vps-files-message'
    );
  }

  async function zip(rel) {
    const base = (rel || '').split('/').filter(Boolean).pop() || 'root';
    await downloadAuthorized(
      `/api/instances/${id()}/archive?path=${encodeURIComponent(rel || '')}`,
      base + '.zip',
      'vps-files-message'
    );
  }

  async function del(rel, folder) {
    const label = folder ? 'folder and its contents' : 'file';
    if (!window.confirm(`Delete this ${label}?\n/${rel}`)) return;
    try {
      await api(
        'DELETE',
        `/api/instances/${id()}/file?path=${encodeURIComponent(rel)}&recursive=${folder ? '1' : '0'}`
      );
      msg('Deleted.');
      selected = '';
      delete listCache[path];
      await refresh({ force: true });
    } catch (e) {
      msg(e.message);
    }
  }

  async function moveEntry(from, folder) {
    const to = await window.cfPrompt('Destination path (relative to /)', from, {
      title: 'Move / rename',
      label: folder ? 'New folder path' : 'New file path',
      confirm: 'Move',
    });
    if (!to) return;
    try {
      await api('POST', `/api/instances/${id()}/move`, { from, to: to.trim(), folder: !!folder });
      msg('Moved.');
      selected = '';
      listCache = Object.create(null);
      await refresh({ force: true });
    } catch (e) {
      msg(e.message);
    }
  }

  async function openEditor(rel) {
    editing = rel;
    try {
      const data = await api('GET', `/api/instances/${id()}/file?path=${encodeURIComponent(rel)}&text=1`);
      if ($('vps-files-editor-title')) $('vps-files-editor-title').textContent = '/' + rel;
      if ($('vps-files-editor-content')) $('vps-files-editor-content').value = data.content || '';
      if ($('vps-files-editor-message')) $('vps-files-editor-message').textContent = '';
      $('vps-files-editor-dialog')?.showModal();
    } catch (e) {
      msg(e.message);
    }
  }

  async function uploadItems(items, directories) {
    if (busy) return;
    const inst = id();
    if (!inst) {
      msg('Select a VPS first.');
      return;
    }
    if (!items.length && !(directories || []).length) {
      msg('No files found.');
      return;
    }
    busy = true;
    try {
      const dirs = new Set(directories || []);
      for (const item of items) {
        const relative = item.relativePath || item.file.name;
        const parts = relative.split('/');
        if (parts.some((p) => !p || p === '.' || p === '..')) throw new Error(`Invalid path for ${item.file.name}`);
        if (item.file.size > 4 * 1024 * 1024) throw new Error(`${relative} exceeds the 4 MB upload limit.`);
        for (let i = 1; i < parts.length; i++) dirs.add(parts.slice(0, i).join('/'));
      }
      const ordered = [...dirs].sort((a, b) => a.split('/').length - b.split('/').length || a.localeCompare(b));
      for (let i = 0; i < ordered.length; i++) {
        msg(`Folder ${i + 1}/${ordered.length}: ${ordered[i]}`);
        await api('POST', `/api/instances/${inst}/folder`, { path: childPath(ordered[i]) });
      }
      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        const relative = item.relativePath || item.file.name;
        msg(`Upload ${i + 1}/${items.length}: ${relative}`);
        await apiRaw(
          'PUT',
          `/api/instances/${inst}/file?path=${encodeURIComponent(childPath(relative))}`,
          item.file,
          item.file.type || 'application/octet-stream'
        );
      }
      msg(`Uploaded ${items.length} file(s).`);
      listCache = Object.create(null);
      await refresh({ force: true });
    } catch (e) {
      msg(e.message || 'Upload failed');
    } finally {
      busy = false;
    }
  }

  async function collectDropped(dt) {
    if (typeof collectDroppedVolumeItems === 'function') {
      return collectDroppedVolumeItems(dt);
    }
    const files = [];
    const directories = new Set();
    const items = Array.from(dt.items || []);
    async function visit(entry, parent) {
      if (!entry) return;
      const relative = parent ? parent + '/' + entry.name : entry.name;
      if (entry.isDirectory) {
        directories.add(relative);
        const reader = entry.createReader();
        while (true) {
          const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
          if (!batch.length) break;
          for (const child of batch) await visit(child, relative);
        }
        return;
      }
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        files.push({ file, relativePath: relative });
      }
    }
    let usedEntries = false;
    for (const item of items) {
      if (item.kind !== 'file') continue;
      const entry = typeof item.webkitGetAsEntry === 'function' ? item.webkitGetAsEntry() : null;
      if (entry) {
        usedEntries = true;
        await visit(entry, '');
      } else {
        const file = item.getAsFile?.();
        if (file) files.push({ file, relativePath: file.name });
      }
    }
    if (!usedEntries && !files.length) {
      for (const file of Array.from(dt.files || [])) {
        files.push({ file, relativePath: file.webkitRelativePath || file.name });
      }
    }
    return { files, directories: [...directories] };
  }

  function selectedOrWarn() {
    const e = findEntry(selected);
    if (!e) {
      msg('Select a file or folder first.');
      return null;
    }
    return e;
  }

  function wire() {
    if ($('vps-files')?.dataset.wired === '1') return;
    if ($('vps-files')) $('vps-files').dataset.wired = '1';
    $('vps-files-refresh')?.addEventListener('click', () => refresh({ force: true }));
    $('vps-files-up')?.addEventListener('click', () => {
      path = path.split('/').slice(0, -1).join('/');
      selected = '';
      refresh();
    });
    $('vps-files-zip')?.addEventListener('click', () => {
      const e = findEntry(selected);
      zip(e && e.kind === 'folder' ? e.path : path);
    });
    $('vps-files-upload')?.addEventListener('click', () => $('vps-files-input')?.click());
    $('vps-files-upload-folder')?.addEventListener('click', () => $('vps-files-folder-input')?.click());
    $('vps-files-input')?.addEventListener('change', async () => {
      try {
        await uploadItems([...($('vps-files-input').files || [])].map((file) => ({ file, relativePath: file.name })));
      } finally {
        $('vps-files-input').value = '';
      }
    });
    $('vps-files-folder-input')?.addEventListener('change', async () => {
      try {
        await uploadItems(
          [...($('vps-files-folder-input').files || [])].map((file) => ({
            file,
            relativePath: file.webkitRelativePath || file.name,
          }))
        );
      } finally {
        $('vps-files-folder-input').value = '';
      }
    });
    $('vps-files-mkdir')?.addEventListener('click', async () => {
      const name = await window.cfPrompt('New folder name', '', {
        title: 'Create folder',
        label: 'Folder name',
        confirm: 'Create',
      });
      if (!name) return;
      try {
        await api('POST', `/api/instances/${id()}/folder`, { path: childPath(name.trim()) });
        delete listCache[path];
        await refresh({ force: true });
      } catch (e) {
        msg(e.message);
      }
    });
    $('vps-files-mkfile')?.addEventListener('click', async () => {
      const name = await window.cfPrompt('New text file name', '', {
        title: 'Create file',
        label: 'File name',
        confirm: 'Create',
      });
      if (!name) return;
      try {
        const p = childPath(name.trim());
        await apiRaw(
          'PUT',
          `/api/instances/${id()}/file?path=${encodeURIComponent(p)}`,
          new Blob([''], { type: 'text/plain' }),
          'text/plain'
        );
        delete listCache[path];
        await refresh({ force: true });
        setSelected(p);
        await openEditor(p);
      } catch (e) {
        msg(e.message);
      }
    });
    $('vps-files-open')?.addEventListener('click', () => {
      const e = selectedOrWarn();
      if (!e || e.kind !== 'folder') return;
      path = e.path;
      selected = '';
      refresh();
    });
    $('vps-files-dl')?.addEventListener('click', () => {
      const e = selectedOrWarn();
      if (!e || e.kind !== 'file') return;
      download(e.path);
    });
    $('vps-files-edit')?.addEventListener('click', () => {
      const e = selectedOrWarn();
      if (!e || e.kind !== 'file') return;
      openEditor(e.path);
    });
    $('vps-files-move')?.addEventListener('click', () => {
      const e = selectedOrWarn();
      if (!e) return;
      moveEntry(e.path, e.kind === 'folder');
    });
    $('vps-files-del')?.addEventListener('click', () => {
      const e = selectedOrWarn();
      if (!e) return;
      del(e.path, e.kind === 'folder');
    });
    $('vps-files-editor-close')?.addEventListener('click', () => $('vps-files-editor-dialog')?.close());
    $('vps-files-editor-save')?.addEventListener('click', async () => {
      const m = $('vps-files-editor-message');
      try {
        await apiRaw(
          'PUT',
          `/api/instances/${id()}/file?path=${encodeURIComponent(editing)}`,
          new Blob([$('vps-files-editor-content').value], { type: 'text/plain; charset=utf-8' }),
          'text/plain; charset=utf-8'
        );
        if (m) m.textContent = 'Saved.';
        delete listCache[path];
        await refresh({ force: true });
      } catch (e) {
        if (m) m.textContent = e.message;
      }
    });
    const panel = $('vps-files');
    const drop = $('vps-files-drop');
    const hint = $('vps-files-drop-hint');
    let dragDepth = 0;
    function setDragOver(on) {
      panel?.classList.toggle('is-dragover', on);
      drop?.classList.toggle('is-dragover', on);
      if (hint) hint.hidden = !on;
    }
    function onDragEnter(e) {
      if (!access) return;
      e.preventDefault();
      e.stopPropagation();
      dragDepth += 1;
      setDragOver(true);
    }
    function onDragOver(e) {
      if (!access) return;
      e.preventDefault();
      e.stopPropagation();
      if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
      setDragOver(true);
    }
    function onDragLeave(e) {
      if (!access) return;
      e.preventDefault();
      e.stopPropagation();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) setDragOver(false);
    }
    async function onDrop(e) {
      if (!access) return;
      e.preventDefault();
      e.stopPropagation();
      dragDepth = 0;
      setDragOver(false);
      try {
        const dropped = await collectDropped(e.dataTransfer);
        if (!dropped.files.length && !(dropped.directories || []).length) {
          msg('No files or folders in that drop.');
          return;
        }
        msg(`Preparing ${dropped.files.length} file(s)…`);
        await uploadItems(dropped.files, dropped.directories);
      } catch (err) {
        msg(err.message || 'Could not read dropped files or folders');
      }
    }
    if (panel) {
      panel.addEventListener('dragenter', onDragEnter);
      panel.addEventListener('dragover', onDragOver);
      panel.addEventListener('dragleave', onDragLeave);
      panel.addEventListener('drop', onDrop);
    }
    syncSelectionActions();
  }

  window.setVPSFilesAccess = function setVPSFilesAccess(on) {
    wire();
    access = !!on;
    const panel = $('vps-files');
    if (panel) panel.hidden = !access;
    setWorkspaceLayout();
    if (!access) {
      entries = [];
      selected = '';
      listCache = Object.create(null);
      const list = $('vps-files-list');
      if (list) list.replaceChildren();
      msg('');
      return;
    }
    const next = id();
    if (next && bound !== next) {
      bound = next;
      path = '';
      selected = '';
      listCache = Object.create(null);
    }
    refresh({ force: true });
  };

  window.refreshVPSFiles = function refreshVPSFiles(inst) {
    wire();
    setWorkspaceLayout();
    if (!access) {
      const panel = $('vps-files');
      if (panel) panel.hidden = true;
      return;
    }
    const next = (inst && inst.id) || id();
    if (!next) return;
    if (bound !== next) {
      bound = next;
      path = '';
      selected = '';
      listCache = Object.create(null);
      refresh({ force: true });
    }
  };

  document.addEventListener('DOMContentLoaded', () => {
    wire();
    window.setVPSFilesAccess(false);
  });
  window.addEventListener('hashchange', () => {
    if (location.hash === '#detail-terminal' && access) refresh();
  });
})();
