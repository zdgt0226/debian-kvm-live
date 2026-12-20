// M5b: startup entrypoint — loaded last so every js/tab-*.js module
// has defined its functions; kicks off the auth/status bootstrap
// chain. Split from the former monolithic app.js
// (docs/COLLABORATION_DESIGN.md §6.3); classic script, no modules.


  bootCheck();
