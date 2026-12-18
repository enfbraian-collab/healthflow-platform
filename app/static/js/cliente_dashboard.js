const menu = document.getElementById('menu');
const sidebar = document.getElementById('sidebar');
menu.addEventListener('click', () => { const open = sidebar.classList.toggle('open'); menu.setAttribute('aria-expanded', String(open)); });
document.addEventListener('click', e => { if (!sidebar.contains(e.target) && !menu.contains(e.target)) { sidebar.classList.remove('open'); menu.setAttribute('aria-expanded','false'); } });
