# SPDX-License-Identifier: Apache-2.0
#
# Pruebas Pester (3.4) del instalador de la tarea programada del colector.
# No registran ninguna tarea real: la costura schtasks se intercepta con Mock.
#
#   Invoke-Pester -Script .\tests\Install-VigiaCollector.Tests.ps1

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. "$here/../collectors/Install-VigiaCollector.ps1"

Describe 'New-VigiaCollectorTaskSpec (especificacion pura)' {
    It 'usa valores por defecto sensatos' {
        $spec = New-VigiaCollectorTaskSpec
        $spec.TaskName        | Should Be 'VIGIA-SOC Colector'
        $spec.IntervalMinutes | Should Be 60
    }
    It 'respeta un intervalo personalizado' {
        $spec = New-VigiaCollectorTaskSpec -IntervalMinutes 15
        $spec.IntervalMinutes | Should Be 15
    }
    It 'el comando referencia el colector y la base de datos' {
        $spec = New-VigiaCollectorTaskSpec -Database 'C:\datos\real.db'
        $spec.Command | Should Match 'windows_collect\.ps1'
        $spec.Command | Should Match 'real\.db'
        $spec.Command | Should Match 'ingest'
    }
    It 'rechaza un intervalo fuera de rango' {
        { New-VigiaCollectorTaskSpec -IntervalMinutes 0 } | Should Throw
    }
}

Describe 'Get-VigiaPythonFromVersionText (parseo puro)' {
    It 'extrae la version de "Python 3.14.4"' {
        Get-VigiaPythonFromVersionText 'Python 3.14.4' | Should Be '3.14.4'
    }
    It 'devuelve vacio ante texto sin version' {
        Get-VigiaPythonFromVersionText 'no python here' | Should BeNullOrEmpty
    }
}

Describe 'Register-VigiaCollectorTask (registro supervisado)' {
    Mock Invoke-VigiaSchtasks { return $true } -Verifiable

    It 'con -WhatIf NO registra la tarea (dry-run)' {
        $spec = New-VigiaCollectorTaskSpec
        $r = Register-VigiaCollectorTask -Spec $spec -WhatIf
        $r.Executed | Should Be $false
        Assert-MockCalled Invoke-VigiaSchtasks -Times 0 -Scope It
    }
    It 'al ejecutar registra la tarea una vez' {
        $spec = New-VigiaCollectorTaskSpec
        $r = Register-VigiaCollectorTask -Spec $spec
        $r.Executed | Should Be $true
        $r.Ok       | Should Be $true
        Assert-MockCalled Invoke-VigiaSchtasks -Times 1 -Scope It
    }
}
