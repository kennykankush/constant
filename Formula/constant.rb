class Constant < Formula
  desc "Local-first subconscious agent cognition kernel for Claude Code, Codex, OpenCode, and Antigravity"
  homepage "https://constant.sh"
  version "0.16.2"
  license "MIT"

  on_macos do
    on_arm do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/859626140",
          headers: ["Accept: application/octet-stream"]
      sha256 "2df8f91be9660ecff9df4356b0c4c5d8321baa272afafef4475701df7f1d9042"
    end
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/859626150",
          headers: ["Accept: application/octet-stream"]
      sha256 "131b44f9f5436fa9a950034a0912f4f606792f63437083d7f9b98d9446769577"
    end
  end

  on_linux do
    on_intel do
      url "https://api.github.com/repos/kennykankush/constant/releases/assets/859626203",
          headers: ["Accept: application/octet-stream"]
      sha256 "4223591cd5249bcd53bb422a0b42201c0b8102aea82612b9d38e8fbd326cc5ab"
    end
  end

  def install
    bin.install "constant"
  end

  test do
    assert_match "constant #{version}", shell_output("#{bin}/constant --version")
  end
end
