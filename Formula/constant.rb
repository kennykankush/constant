class Constant < Formula
  desc "Local-first subconscious agent cognition kernel for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.16.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/856485559",
          headers: ["Accept: application/octet-stream"]
      sha256 "8d79ff2e397d65dbdb0b2856468582ac5d004ccdd76b2f50dc6990fb59b4854b"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/856485557",
          headers: ["Accept: application/octet-stream"]
      sha256 "e310ad82290db58317c57d16a06543a765f2bee5a9906006040ce5cb3d51abea"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/856485560",
          headers: ["Accept: application/octet-stream"]
      sha256 "1ae71b0e356c36bb682c5ce700424239ac2b7e3a09ec8dbaa97aa123d70701d0"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
