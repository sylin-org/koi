{
  description = "Koi network daemon and optional Kubernetes bridge";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      perSystem = nixpkgs.lib.genAttrs systems;
      workspace = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace;
    in {
      packages = perSystem (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          build = name: pkg: pkgs.rustPlatform.buildRustPackage ({
            pname = name;
            inherit (workspace.package) version;
            src = self;
            cargoLock.lockFile = ./Cargo.lock;
            cargoBuildFlags = [ "-p" pkg ];
            cargoTestFlags = [ "-p" pkg "--lib" ];
            nativeBuildInputs = [ pkgs.cmake pkgs.perl pkgs.pkg-config ]
              ++ pkgs.lib.optional (system == "x86_64-linux") pkgs.nasm;
            dontUseCmakeConfigure = true;
            meta = {
              inherit (workspace.package) homepage;
              license = with pkgs.lib.licenses; [ asl20 mit ];
              mainProgram = name;
            };
          } // pkgs.lib.optionalAttrs (self ? rev) { KOI_BUILD_REVISION = self.rev; });
        in rec {
          koi = build "koi" "koi-daemon";
          koi-k8s = build "koi-k8s" "koi-k8s";
          default = koi;
        });
    };
}
