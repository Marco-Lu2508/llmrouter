// Theme vor dem ersten Paint setzen: gespeicherte Wahl, sonst Systemeinstellung (hell/dunkel)
try{var t=localStorage.getItem('lr-theme');if(t==='dark'||(!t&&matchMedia('(prefers-color-scheme: dark)').matches))document.documentElement.classList.add('dark')}catch(e){}
