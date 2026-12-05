class Constant < Formula
  desc "Local-first agent cognition layer for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.14.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/835438530",
          headers: ["Accept: application/octet-stream"]
      sha256 "50aae5c48d039696d2926c197f279d8cc7286f5f6255de6e026c796bb4c6e560"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/835438529",
          headers: ["Accept: application/octet-stream"]
      sha256 "e8029a98085dea15551231f223f71ec57b7f05b3429ac59d2d1c62e9bcdd762e"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/835438528",
          headers: ["Accept: application/octet-stream"]
      sha256 "13ef18f0a497820d658c7c6c94ca276b5a2531a626b9fdcfe5ca3dc061ed230e"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
