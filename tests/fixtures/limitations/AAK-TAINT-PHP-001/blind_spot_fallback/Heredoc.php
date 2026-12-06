<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        $script = <<<SH
        tar czf /tmp/out.tgz {$command}
        SH;
        shell_exec($script);
        return 'ok';
    }
}
