// Renders the public profile card.
function renderBio(container, user) {
  container.innerHTML = "<h2>" + user.displayName + "</h2><p>" + user.bio + "</p>";
}

module.exports = { renderBio };
