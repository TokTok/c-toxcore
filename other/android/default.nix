# Build toxcore for Android apps, and make shells for building them.
#
#   nix-build other/android -A toxcore
#   nix-build other/android -A prefixes.arm64-v8a
#   nix-shell -E '(import other/android { }).shell { }'
#
# Each ABI's directory has the static libraries in lib/, with pkg-config files,
# and libtoxcore.so made from them in shared/, for apps that load toxcore at run
# time. Both are built for the lowest API level any of our apps supports.
#
# The same apps on desktops use `toxcore-desktop`, built with `pkgs` for this
# machine:
#
#   nix-build other/android -A toxcore-desktop
{
  abis ? null,
}:
let
  nixpkgs = builtins.fetchTarball {
    url = "https://releases.nixos.org/nixpkgs/nixpkgs-26.11pre1126808.619c39f6eac5/nixexprs.tar.xz";
    sha256 = "sha256-3Xq+XlDu5l+UJ0cc+Jigs84+tz7Qu92NgXVHgJwC52M=";
  };
  config = {
    allowUnfree = true;
    android_sdk.accept_license = true;
  };
  pkgs = import nixpkgs { inherit config; };
  inherit (pkgs) lib;
  ndkVersion = "29.0.14206865";
  api = "24";
  targets = {
    armeabi-v7a = {
      config = "armv7a-unknown-linux-androideabi";
      clang = "armv7a-linux-androideabi";
    };
    arm64-v8a = {
      config = "aarch64-unknown-linux-android";
      clang = "aarch64-linux-android";
    };
    x86 = {
      config = "i686-unknown-linux-android";
      clang = "i686-linux-android";
    };
    x86_64 = {
      config = "x86_64-unknown-linux-android";
      clang = "x86_64-linux-android";
    };
  };
  src = lib.cleanSourceWith {
    src = lib.cleanSource ../..;
    filter = path: _: !(lib.hasPrefix "bazel-" (baseNameOf path) || lib.hasPrefix "_build" (baseNameOf path));
  };
  cmakeFlags = [
    "-DUNITTEST=OFF"
    "-DDHT_BOOTSTRAP=OFF"
    "-DBOOTSTRAP_DAEMON=OFF"
    "-DMUST_BUILD_TOXAV=ON"
    "-DEXPERIMENTAL_API=ON"
    "-DCMAKE_POSITION_INDEPENDENT_CODE=ON"
    "-DCMAKE_INSTALL_LIBDIR=lib"
    "-DCMAKE_INSTALL_INCLUDEDIR=include"
  ];

  prefix =
    abi:
    let
      cross = import nixpkgs {
        inherit config;
        crossSystem = {
          inherit (targets.${abi}) config;
          androidSdkVersion = api;
          androidNdkVersion = lib.head (lib.splitString "." ndkVersion);
          useAndroidPrebuilt = true;
        };
        # nixpkgs leaves the API level out of -target. Its own __ANDROID_API__ then
        # warns, and libtool thinks -fPIC doesn't work.
        crossOverlays = [
          (final: prev: {
            stdenv = prev.overrideCC prev.stdenv (
              prev.stdenv.cc.override (old: {
                extraBuildCommands = (old.extraBuildCommands or "") + ''
                  echo "-target ${targets.${abi}.clang}${api}" >>$out/nix-support/cc-cflags
                  sed -i 's/ -D__ANDROID_API__=[0-9]*//g' $out/nix-support/cc-cflags
                '';
              })
            );
          })
        ];
      };
      libsodium = cross.libsodium.overrideAttrs (old: {
        dontDisableStatic = true;
        configureFlags = (old.configureFlags or [ ]) ++ [ "--with-pic" ];
      });
      # Don't link the libvpx programs with -static: we don't build them.
      libvpx = cross.libvpx.overrideAttrs (old: {
        env = (old.env or { }) // {
          NIX_LDFLAGS = "";
        };
        outputs = [
          "out"
          "dev"
        ];
        postPatch = (old.postPatch or "") + ''
          sed -i 's/check_add_ldflags -static/true/' build/make/configure.sh
        '';
        # Assemble ARM code with clang, not yasm.
        preConfigure = (old.preConfigure or "") + lib.optionalString (abi == "armeabi-v7a") ''
          export AS="$CC -c"
        '';
        configureFlags =
          map (
            f:
            if f == "--enable-shared" then
              "--disable-shared"
            else
              builtins.replaceStrings [ "-linux-gcc" ] [ "-android-gcc" ] f
          ) (lib.filter (f: abi != "armeabi-v7a" || f != "--as=yasm") old.configureFlags)
          ++ [
            "--disable-vp9"
            "--disable-vp9-highbitdepth"
            "--disable-examples"
            "--disable-tools"
            "--disable-unit-tests"
            "--enable-pic"
          ];
      });
      libopus = cross.libopus.overrideAttrs (old: {
        mesonFlags = old.mesonFlags ++ [
          "-Ddefault_library=static"
          "-Dextra-programs=disabled"
          "-Dtests=disabled"
        ];
      });
      toxcore = cross.stdenv.mkDerivation {
        pname = "toxcore";
        version = "android";
        inherit src;
        nativeBuildInputs = [
          pkgs.cmake
          pkgs.pkg-config
        ];
        buildInputs = [
          libsodium
          libopus
          libvpx
        ];
        cmakeFlags = cmakeFlags ++ [ "-DENABLE_SHARED=OFF" ];
      };
    in
    pkgs.runCommand "toxcore-android-${abi}" { } ''
      mkdir -p $out/lib/pkgconfig $out/shared
      ln -s ${toxcore}/include $out/include
      ln -s ${toxcore}/lib/libtoxcore.a ${libsodium}/lib/libsodium.a ${libopus}/lib/libopus.a ${libvpx}/lib/libvpx.a $out/lib/
      # Not in lib/, where the linker would take it over libtoxcore.a.
      ${cross.stdenv.cc}/bin/${cross.stdenv.cc.targetPrefix}cc -shared -o $out/shared/libtoxcore.so \
        -Wl,-soname,libtoxcore.so -Wl,-z,max-page-size=16384 \
        -Wl,--whole-archive ${toxcore}/lib/libtoxcore.a -Wl,--no-whole-archive \
        ${libsodium}/lib/libsodium.a ${libopus}/lib/libopus.a ${libvpx}/lib/libvpx.a -lm -llog
      pc() {
        printf 'Name: %s\nDescription: %s\nVersion: %s\nRequires: %s\nCflags: -I%s\nLibs: -L%s %s\n' \
          "$1" "$1" "$2" "$3" "$4" "$out/lib" "$5" >"$out/lib/pkgconfig/$1.pc"
      }
      pc libsodium ${libsodium.version} "" ${libsodium.dev or libsodium}/include -lsodium
      pc opus ${libopus.version} "" ${libopus.dev or libopus}/include/opus -lopus
      pc vpx ${libvpx.version} "" ${libvpx.dev}/include "-lvpx -lm"
      pc toxcore "$(sed -n 's/^Version: //p' ${toxcore}/lib/pkgconfig/toxcore.pc)" "libsodium opus vpx" $out/include -ltoxcore
    '';

  # One ABI's toxcore, for apps that build per ABI themselves.
  prefixes = lib.genAttrs (lib.attrNames targets) prefix;

  toxcore = pkgs.linkFarm "toxcore-android" (
    map (abi: {
      name = abi;
      path = prefixes.${abi};
    }) (if abis == null then lib.attrNames targets else abis)
  );

  toxcore-desktop = pkgs.stdenv.mkDerivation {
    pname = "toxcore";
    version = "desktop";
    inherit src cmakeFlags;
    nativeBuildInputs = [
      pkgs.cmake
      pkgs.pkg-config
    ];
    buildInputs = [
      pkgs.libsodium
      pkgs.libopus
      pkgs.libvpx
    ];
  };

  shell =
    {
      platformVersions ? [ "36" ],
      buildToolsVersions ? [ "36.0.0" ],
      cmakeVersions ? [ ],
      jdk ? pkgs.jdk17,
      packages ? [ ],
      env ? { },
    }:
    let
      android = pkgs.androidenv.composeAndroidPackages {
        inherit platformVersions buildToolsVersions cmakeVersions;
        includeNDK = true;
        ndkVersions = [ ndkVersion ];
      };
      sdk = "${android.androidsdk}/libexec/android-sdk";
    in
    pkgs.mkShell (
      {
        packages = [
          android.androidsdk
          jdk
        ]
        ++ packages;
        ANDROID_HOME = sdk;
        ANDROID_SDK_ROOT = sdk;
        ANDROID_NDK_HOME = "${sdk}/ndk/${ndkVersion}";
        JAVA_HOME = jdk.home;
        # Gradle's own aapt2 doesn't run on NixOS.
        GRADLE_OPTS = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${sdk}/build-tools/${lib.last buildToolsVersions}/aapt2";
        TOXCORE_ANDROID = toxcore;
      }
      // env
    );
in
{
  inherit
    pkgs
    prefixes
    toxcore
    toxcore-desktop
    shell
    ;
}
