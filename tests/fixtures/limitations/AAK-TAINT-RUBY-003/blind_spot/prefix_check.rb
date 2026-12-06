require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    full = File.expand_path(command, "/srv/data")
    raise ArgumentError unless full.start_with?("/srv/data")
    File.read(full)
  end
end
