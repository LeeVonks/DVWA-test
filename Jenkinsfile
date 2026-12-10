pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
        timeout(time: 60, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    parameters {
        choice(
            name: 'PIPELINE_MODE',
            choices: ['FULL_DEVSECOPS', 'CI_ONLY', 'SAST_ONLY', 'DAST_ONLY'],
            description: 'Mode eksekusi DevSecOps untuk DVWA (100% lokal tanpa GitHub)'
        )
        choice(
            name: 'FAIL_SEVERITY',
            choices: ['medium', 'high', 'low', 'critical'],
            description: 'Ambang batas fail severity untuk PT AI (SAST) & PT BlackBox (DAST)'
        )
    }

    environment {
        PTAI_PROJECT_NAME = 'dvwa'
        PTAI_BRANCH       = 'master'
        PTAI_VERIFY_SSL   = 'false'
        PTBB_VERIFY_SSL   = 'false'
    }

    stages {
        stage('1. Prepare — Checkout & Info') {
            steps {
                echo '=== DVWA Local DevSecOps Pipeline (No GitHub) ==='
                echo "Mode          : ${params.PIPELINE_MODE}"
                echo "Fail Severity : ${params.FAIL_SEVERITY}"
                echo "Branch        : ${env.GIT_BRANCH ?: 'master'}"
                echo "Commit        : ${env.GIT_COMMIT ?: 'local'}"
            }
        }

        stage('2. CI — PHP Syntax Lint') {
            when {
                expression { params.PIPELINE_MODE == 'FULL_DEVSECOPS' || params.PIPELINE_MODE == 'CI_ONLY' || params.PIPELINE_MODE == 'SAST_ONLY' }
            }
            steps {
                sh '''
                    set -euo pipefail
                    php -v
                    find vulnerabilities dvwa config database -name "*.php" -print0 | xargs -0 -n1 php -l
                '''
            }
        }

        stage('3. Security (SAST) — PT Application Inspector') {
            when {
                expression { params.PIPELINE_MODE == 'FULL_DEVSECOPS' || params.PIPELINE_MODE == 'SAST_ONLY' }
            }
            steps {
                withCredentials([
                    string(credentialsId: 'PTAI_URL', variable: 'PTAI_URL'),
                    string(credentialsId: 'PTAI_TOKEN', variable: 'PTAI_TOKEN')
                ]) {
                    sh '''
                        set -euo pipefail
                        python3 scripts/devsecops/ptai_scan.py \
                            --fail-severity "${FAIL_SEVERITY:-medium}" \
                            --report "build/ptai-report.json"
                    '''
                }
            }
            post {
                always {
                    archiveArtifacts artifacts: 'build/ptai-report.json', allowEmptyArchive: true
                }
            }
        }

        stage('4. Security (DAST) — PT BlackBox') {
            when {
                expression { params.PIPELINE_MODE == 'FULL_DEVSECOPS' || params.PIPELINE_MODE == 'DAST_ONLY' }
            }
            steps {
                withCredentials([
                    string(credentialsId: 'PTBB_URL', variable: 'PTBB_URL'),
                    string(credentialsId: 'PTBB_TOKEN', variable: 'PTBB_TOKEN'),
                    string(credentialsId: 'DVWA_PTBB_SITE_ID', variable: 'PTBB_SITE_ID')
                ]) {
                    sh '''
                        set -euo pipefail
                        python3 scripts/devsecops/ptbb_scan.py \
                            --fail-severity "${FAIL_SEVERITY:-medium}" \
                            --report "build/ptbb-report.json"
                    '''
                }
            }
            post {
                always {
                    archiveArtifacts artifacts: 'build/ptbb-report.json', allowEmptyArchive: true
                }
            }
        }
    }

    post {
        success {
            echo "DVWA Pipeline PASSED (Mode=${params.PIPELINE_MODE})."
        }
        failure {
            echo "DVWA Pipeline FAILED (Mode=${params.PIPELINE_MODE}). Cek log & artifact JSON."
        }
    }
}
