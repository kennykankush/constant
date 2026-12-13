class Constant < Formula
  desc "Local-first agent cognition layer for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.16.3"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/875988076",
          headers: ["Accept: application/octet-stream"]
      sha256 "66da97090ae6b10454bf84a1b0df6c279ca07105a5b4685fdd885e1b8d3dd55b"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/875988082",
          headers: ["Accept: application/octet-stream"]
      sha256 "5c170b57d48c674648a381b0070541e63b35d05e089509b5966f8800a7a487c4"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/875988075",
          headers: ["Accept: application/octet-stream"]
      sha256 "a3ad09503365f67219b0556928b6d826af00c83d0b81dca74a27410c582239b7"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
