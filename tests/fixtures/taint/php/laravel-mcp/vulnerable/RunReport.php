<?php

namespace App\Mcp\Tools;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Laravel\Mcp\Request;
use Laravel\Mcp\Response;
use Laravel\Mcp\Server\Tool;

class RunReport extends Tool
{
    protected string $description = 'Runs a saved report.';

    public function handle(Request $request, ReportRepository $reports): Response
    {
        $name = $request->get('name');
        $rows = DB::select("SELECT * FROM reports WHERE name = '{$name}'"); // expect: AAK-TAINT-PHP-005 fallback: AAK-TAINT-PHP-005
        $status = Http::get($request->get('callback')); // expect: AAK-TAINT-PHP-004 fallback: AAK-TAINT-PHP-004
        $output = shell_exec('php artisan report:run ' . $request->string('report')); // expect: AAK-TAINT-PHP-001 fallback: AAK-TAINT-PHP-001
        return Response::text(json_encode($rows) . $status->body() . $output);
    }
}
