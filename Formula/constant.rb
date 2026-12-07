class Constant < Formula
  desc "Local-first subconscious agent cognition kernel for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.15.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/844150360",
          headers: ["Accept: application/octet-stream"]
      sha256 "543792b26010f16fd30fe1a97260796280dd68d52e2f95fa31740e705093b923"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/844150362",
          headers: ["Accept: application/octet-stream"]
      sha256 "a596bc29222dd2dd78b3944f6d756635b77826370ccb579a1fb5ef3199929bd1"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/844150357",
          headers: ["Accept: application/octet-stream"]
      sha256 "899339fa79110dd95c31db458c56650e3b8c748ea34fbf9b72218d10e828752c"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
