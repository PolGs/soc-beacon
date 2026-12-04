// Before the first paint, so the page does not flash in the wrong colours
(() => { let t; try { t = localStorage.theme } catch {} document.documentElement.dataset.theme = t || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark') })()
