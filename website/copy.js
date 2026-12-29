const button = document.getElementById('copy-btn');
const command = document.getElementById('install-cmd');

button.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(command.textContent.trim());
    button.textContent = 'Copied!';
    button.classList.add('copied');
  } catch {
    window.getSelection().selectAllChildren(command);
    button.textContent = 'Copy manually';
  }
  setTimeout(() => {
    button.textContent = 'Copy';
    button.classList.remove('copied');
  }, 2000);
});
