{
  description = "P2Poolv2 - Peer to peer mining pool for bitcoin";

  inputs = {
    nixpkgs.url = "nixpkgs/nixpkgs-26.11";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
    advisory-db = {
      url = "github:rustsec/advisory-db";
      flake = false;
    };
  };

  outputs =
    {
      self,
      advisory-db,
      nixpkgs,
      flake-utils,
      rust-overlay,
      crane,
      ...
    }:

    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };
        # adopt rust toolchain from rust-toolchain.toml file
        rust = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;

        # Native build inputs: tools needed at build time (pkg-config propagates
        # CFLAGS/LDFLAGS for the libraries below)
        nativeBuildInputs = with pkgs; [
          cacert
          pkg-config
          rustPlatform.bindgenHook
        ];

        # Build inputs: shared libraries the workspace links against
        buildInputs = with pkgs; [
          openssl
          rocksdb
          zlib
          snappy
          zstd
          zeromq
        ];

        craneLib = (crane.mkLib pkgs).overrideToolchain rust;

        unfilteredRoot = ./.;
        src = nixpkgs.lib.fileset.toSource {
          root = unfilteredRoot;
          fileset = nixpkgs.lib.fileset.unions [
            # craneLib.filterCargoSources only keeps .rs and .toml files by default.
            (craneLib.fileset.commonCargoSources unfilteredRoot)
            # Include .dat genesis files so include_bytes! can find them at build time.
            (nixpkgs.lib.fileset.fileFilter (file: file.hasExt "dat") ./p2poolv2_lib/src/shares/genesis)
            # include api static files
            (nixpkgs.lib.fileset.maybeMissing ./p2poolv2_api/static)

            # include testing files
            (nixpkgs.lib.fileset.fileFilter (file: file.hasExt "json") ./p2poolv2_tests)
            (nixpkgs.lib.fileset.fileFilter (file: file.hasExt "txt") ./p2poolv2_tests)
            (nixpkgs.lib.fileset.fileFilter (file: file.hasExt "yml") ./docker)
          ];
        };

        workspaceVersion = (craneLib.crateNameFromCargoToml { inherit src; }).version;

        # Common args shared across all crane builds
        commonArgs = {
          inherit src;
          strictDeps = true;
          buildInputs = buildInputs;
          nativeBuildInputs = nativeBuildInputs;
          pname = "p2poolv2";
        };

        # First build only dependencies (used as a shared cache by subsequent
        # builds).  Both the workspace and individual packages depend on this
        # so the dependency tree is built once.
        depsOnly = craneLib.buildDepsOnly commonArgs;

        # Individual binary packages, each depending on the shared deps-only
        # build to avoid rebuilding the dependency tree.
        p2poolv2_node = craneLib.buildPackage (
          commonArgs
          // {
            pname = "p2poolv2_node";
            cargoArtifacts = depsOnly;
            cargoExtraArgs = "-p p2poolv2_node";
            version = workspaceVersion;
            doCheck = false;
            # add makeWrapper for postInstall phase
            nativeBuildInputs = nativeBuildInputs ++ [ pkgs.makeWrapper ];

            postInstall = ''
              # copy the static files into the output
              mkdir -p $out/share/p2poolv2
              cp -r p2poolv2_api/static $out/share/p2poolv2/static
              # --set-default: a user-supplied P2POOL_STATIC_DIR still wins
              wrapProgram $out/bin/p2poolv2 --set-default P2POOL_STATIC_DIR $out/share/p2poolv2/static
            '';
          }
        );

        p2poolv2_sim = craneLib.buildPackage (
          commonArgs
          // {
            pname = "p2poolv2_sim";
            cargoArtifacts = depsOnly;
            cargoExtraArgs = "-p p2poolv2_sim --features sim";
            version = workspaceVersion;
            doCheck = false;
          }
        );

      in
      {
        devShells.default = pkgs.mkShell {
          nativeBuildInputs = [
            rust
            pkgs.cargo-nextest
            pkgs.pkg-config
            pkgs.cmake
            pkgs.rustPlatform.bindgenHook
            pkgs.just

            # needed for justfile
            pkgs.cargo-llvm-cov
            pkgs.cargo-deny
          ];
        };

        checks = {
          inherit p2poolv2_node p2poolv2_sim;

          p2poolv2-fmt = craneLib.cargoFmt (
            commonArgs
            // {
              inherit src;
            }
          );

          p2poolv2-doc = craneLib.cargoDoc (
            commonArgs
            // {
              cargoArtifacts = depsOnly;
              cargoDocExtraArgs = "--all";
            }
          );

          p2poolv2-clippy = craneLib.cargoClippy (
            commonArgs
            // {
              cargoArtifacts = depsOnly;
              cargoClippyExtraArgs = "--workspace --all-targets --all-features -- -D warnings";
            }
          );

          p2poolv2-nextest = craneLib.cargoNextest (
            commonArgs
            // {
              cargoArtifacts = depsOnly;
            }
          );

          p2poolv2-deny = craneLib.cargoDeny (commonArgs // { inherit src; });

          p2poolv2-audit = craneLib.cargoAudit (commonArgs // { inherit src advisory-db; });

          p2poolv2-cov = craneLib.cargoLlvmCov (commonArgs // { cargoArtifacts = depsOnly; });
        };

        packages = {
          inherit p2poolv2_node p2poolv2_sim;

          # Default package: the main node binary
          default = p2poolv2_node;

        };

        apps = {
          default = {
            type = "app";
            program = "${p2poolv2_node}/bin/p2poolv2";
            meta.description = "Run the p2poolv2 node";
          };
        };

        formatter = pkgs.nixpkgs-fmt;
      }
    );
}
