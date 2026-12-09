class Constant < Formula
  desc "Local-first subconscious agent cognition kernel for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.16.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/853996940",
          headers: ["Accept: application/octet-stream"]
      sha256 "aea32e647c63d32aa4519cd680efb709ae2de0b754cf44336402b9a90d0b943a"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/853996941",
          headers: ["Accept: application/octet-stream"]
      sha256 "7463628fab905cf07998a3b9c1842c6279cfccd46566e6d26dfdd754f068697d"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/853996933",
          headers: ["Accept: application/octet-stream"]
      sha256 "909ba375709cb2c5ecbf01fdfaea2ae5c4a1c31ae61f9c439384c5ad6a19d2a5"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
