require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    File.read(File.join("/srv/data", command))
  end
end
