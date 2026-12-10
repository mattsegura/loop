// The pages of a profile: one profile (#profiles/<id>), what a new one still needs (#profiles/<id>/setup), a new
// one (#profiles/new), and a profile from another person (#install…).

export default async function page(root, ui, route) {
  if (route.sub === 'new') return (await import('./profiles-new.js')).makeOne(root, ui, route);
  if (route.path[1] === 'setup') return (await import('./profiles-setup.js')).setup(root, ui, route);
  return (await import('./profiles-one.js')).one(root, ui, route);
}

export async function install(root, ui, route) {
  return (await import('./profiles-install.js')).install(root, ui, route);
}
