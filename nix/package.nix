{
  lib,
  python3Packages,
  buildNpmPackage,
  nodejs_22,
  git,
}:
let
  pyproject = lib.importTOML ../pyproject.toml;
  version = pyproject.project.version;

  dashboard = buildNpmPackage {
    pname = "monaitoring-dashboard";
    inherit version;
    src = lib.cleanSource ../frontend;
    nodejs = nodejs_22;
    # Update with: nix run nixpkgs#prefetch-npm-deps -- frontend/package-lock.json
    npmDepsHash = "sha256-GnfAXiYUCI2HOI9bTESTuZuPZg5TURxFciFKbD7GvTM=";
    buildPhase = ''
      runHook preBuild
      npx tsc -b
      npx vite build --outDir dist --emptyOutDir
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      cp -r dist $out
      runHook postInstall
    '';
  };
in
python3Packages.buildPythonApplication {
  pname = "monaitoring";
  inherit version;
  pyproject = true;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../pyproject.toml
      ../README.md
      ../LICENSE
      ../src
      # src/monaitoring/data/monaitoring.yaml is a link to this file.
      ../examples/monaitoring.yaml
    ];
  };

  postPatch = ''
    # nixpkgs' uv-build may trail the range in pyproject.toml; any 0.x with the same layout works.
    sed -i 's/"uv_build[^"]*"/"uv_build"/' pyproject.toml
    grep -qxF 'requires = ["uv_build"]' pyproject.toml
    rm -rf src/monaitoring/web
    cp -r ${dashboard} src/monaitoring/web
    chmod -R u+w src/monaitoring/web
  '';

  build-system = [ python3Packages.uv-build ];

  dependencies = with python3Packages; [
    fastapi
    uvicorn
    pydantic
    pyyaml
    httpx
    certifi
    dnspython
    dbus-fast
    prometheus-client
  ];

  optional-dependencies = with python3Packages; {
    apprise = [ apprise ];
    anthropic = [ anthropic ];
  };

  # The linked NixOS repository (`nixos:`) is checked out with git. Carried by the package so it
  # works however the repo is configured (settings, configFile, nixosRepo) and outside the
  # module; --suffix lets a git in services.monaitoring.path (or the user's PATH) win.
  makeWrapperArgs = [
    "--suffix"
    "PATH"
    ":"
    (lib.makeBinPath [ git ])
  ];

  pythonImportsCheck = [
    "monaitoring.app"
    "monaitoring.cli"
  ];

  passthru = { inherit dashboard; };

  meta = {
    description = "AI monitoring for Linux hosts: detects failures, explains them, notifies once";
    homepage = "https://github.com/kazyklas/monaitoring";
    license = lib.licenses.asl20;
    mainProgram = "monaitoring";
    platforms = lib.platforms.linux;
  };
}
