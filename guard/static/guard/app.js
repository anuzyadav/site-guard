// The site works without this file. It adds copy buttons and shows that a check is running.
for (const form of document.querySelectorAll('.scan')) {
  const button = form.querySelector('button');
  form.addEventListener('submit', () => {
    button.disabled = true;
    button.textContent = 'Checking';
  });
  // Coming back with the browser's Back button restores the page as it was left.
  addEventListener('pageshow', () => {
    button.disabled = false;
    button.textContent = 'Check website';
  });
}

if (navigator.clipboard) {
  for (const button of document.querySelectorAll('[data-copy]')) {
    button.hidden = false;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(button.previousElementSibling.textContent);
        button.textContent = 'Copied';
      } catch {
        button.textContent = 'Copy failed';
      }
      setTimeout(() => { button.textContent = 'Copy'; }, 1600);
    });
  }
}
