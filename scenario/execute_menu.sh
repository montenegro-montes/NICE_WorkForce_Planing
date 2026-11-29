#!/bin/bash

# ============================================================
# Batch execution menu: Greedy and MILP
# ============================================================

set -o pipefail

# ----------------------------
# Configuration
# ----------------------------

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${PYTHON_BIN:-$SCRIPT_DIR/.venv/bin/python}"
if [[ ! -x "$PYTHON_BIN" ]] && ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "Pipeline Python is unavailable. Install scenario/requirements.txt in scenario/.venv or set PYTHON_BIN." >&2
    exit 1
fi

ALL_MODELS_DIR="./output/all_models"
ROLE_COSTS_FILE="./data/role_costs.csv"
SCENARIO="RANSOMWARE"

TASKS_GLOB="${ALL_MODELS_DIR}/*/tasks/scenario_tasks_*_*.csv"
ROLES_GLOB="${ALL_MODELS_DIR}/*/roles/enisa_roles_*_details.csv"

# Total annual budgets. The optimizer subtracts the $320,000 initial workforce.
BUDGETS="400000,500000,600000,700000,800000,900000,1000000,1250000,1500000,1750000,2000000,2250000,2500000,2750000,3000000,3250000,3500000,3750000,4000000,4250000,4500000,4750000,5000000"

TASK_ALPHA="0.7"
COST_SCENARIO="avg"
COVERAGE_MODE="hybrid"
CURRENT_ROLES="DD-WRL-004,DD-WRL-006"

GREEDY_OUTPUT_DIR="./output/batch_results_greedy"
MILP_OUTPUT_DIR="./output/batch_results_milp"

# ----------------------------
# Utility functions
# ----------------------------

print_header() {
    clear
    echo "============================================================"
    echo " Ransomware Workforce Optimization"
    echo " Greedy and MILP batch execution"
    echo "============================================================"
    echo
}

check_common_files() {
    if [[ ! -f "$ROLE_COSTS_FILE" ]]; then
        echo "Error: role cost file not found: $ROLE_COSTS_FILE"
        return 1
    fi

    if [[ ! -f "./3-Cost/threat_budget_coverage.py" ]]; then
        echo "Error: threat_budget_coverage.py not found."
        return 1
    fi

    if ! compgen -G "$TASKS_GLOB" > /dev/null; then
        echo "Error: no scenario-task files match:"
        echo "  $TASKS_GLOB"
        return 1
    fi

    if ! compgen -G "$ROLES_GLOB" > /dev/null; then
        echo "Error: no task-role files match:"
        echo "  $ROLES_GLOB"
        return 1
    fi

    return 0
}

run_enisa_mapping() {

    echo
    echo "============================================================"
    echo "Generating ENISA 2024 mapping..."
    echo "============================================================"

    "$PYTHON_BIN" ./1-ThreatEnisa/Enisa_map_2024.py \
        --pdf "./data/1-ENISA/ENISA Threat Landscape 2024_0.pdf" \
        --output "./data/enisa_attack_mapping_2024.csv"

    local status2024=$?

    echo
    echo "============================================================"
    echo "Generating ENISA 2025 mapping..."
    echo "============================================================"

    "$PYTHON_BIN" ./1-ThreatEnisa/Enisa_map_2025.py \
        --pdf "./data/1-ENISA/ENISA Threat Landscape 2025_v1.2.pdf" \
        --output "./data/enisa_attack_mapping_2025.csv"

    local status2025=$?

    echo
    echo "============================================================"
    echo "Execution summary"
    echo "============================================================"
    echo "2024: $status2024"
    echo "2025: $status2025"

    if [[ $status2024 -eq 0 && $status2025 -eq 0 ]]; then
        echo "ENISA mappings generated successfully."
        return 0
    fi

    echo "One or more mappings failed."
    return 1
}

run_mapping() {
    echo
    echo "Running model, method, task, and role mappings..."
    echo

    "$PYTHON_BIN" ./2-MapThreat/run_all_models_methods_roles.py \
        --input-2024 data/enisa_attack_mapping_2024.csv \
        --input-2025 data/enisa_attack_mapping_2025.csv \
        --mitre-json data/enterprise-attack.json \
        --nice-json data/v2-2-0_nf_components.json \
        --task-script ./2-MapThreat/scenario_tasks.py \
        --role-script ./2-MapThreat/map_to_roles.py \
        --output-dir output/all_models \
        --continue-on-error

    local status=$?

    if [[ $status -eq 0 ]]; then
        echo
        echo "Mapping completed successfully."
    else
        echo
        echo "Mapping finished with errors. Exit code: $status"
    fi

    return $status
}

run_batch() {
    local algorithm="$1"
    local output_dir="$2"

    check_common_files || return 1

    echo
    echo "Running batch optimization"
    echo "  Algorithm:     $algorithm"
    echo "  Scenario:      $SCENARIO"
    echo "  Coverage mode: $COVERAGE_MODE"
    echo "  Cost scenario: $COST_SCENARIO"
    echo "  Current roles: $CURRENT_ROLES"
    echo "  Output:        $output_dir"
    echo

    mkdir -p "$output_dir"

    "$PYTHON_BIN" ./3-Cost/threat_budget_coverage.py \
        --batch \
        --scenario-tasks-glob "$TASKS_GLOB" \
        --task-role-glob "$ROLES_GLOB" \
        --role-costs "$ROLE_COSTS_FILE" \
        --batch-scenarios "$SCENARIO" \
        --batch-budgets "$BUDGETS" \
        --task-alpha "$TASK_ALPHA" \
        --current-roles "$CURRENT_ROLES" \
        --batch-algorithms "$algorithm" \
        --batch-cost-scenarios "$COST_SCENARIO" \
        --batch-coverage-modes "$COVERAGE_MODE" \
        --output-dir "$output_dir"

    local status=$?

    if [[ $status -eq 0 ]]; then
        echo
        echo "$algorithm batch execution completed successfully."
    else
        echo
        echo "$algorithm batch execution failed. Exit code: $status"
    fi

    return $status
}

run_greedy() {
    run_batch "greedy" "$GREEDY_OUTPUT_DIR"
}

run_detailed() {
    local algorithm="$1"
    local base_output_dir="$2"
    local results_dir="$base_output_dir"
    local base_dir="$ALL_MODELS_DIR"
    
    local success_count=0
    local error_count=0
    local skipped_count=0

    mkdir -p "$results_dir"

    echo
    echo "Running detailed $algorithm optimization..."
    echo

    for year in 2024 2025; do

        tasks_dir="${base_dir}/${year}/tasks"
        roles_dir="${base_dir}/${year}/roles"

        for method in A B C; do

            pattern="${tasks_dir}/scenario_tasks_${year}_${method}_"*.csv
            found_files=false

            for scenario_tasks in $pattern; do

                [[ -e "$scenario_tasks" ]] || continue
                found_files=true

                filename=$(basename "$scenario_tasks")

                prefix="scenario_tasks_${year}_${method}_"
                embedding="${filename#$prefix}"
                embedding="${embedding%.csv}"

                task_role="${roles_dir}/enisa_roles_${year}_${method}_${embedding}_details.csv"
                local output_dir="${results_dir}/${year}/${method}/${embedding}"

                echo
                echo "============================================================"
                echo "Year:       $year"
                echo "Method:     $method"
                echo "Embedding:  $embedding"
                echo "============================================================"

                if [[ ! -f "$task_role" ]]; then
                    echo "WARNING: role file not found."
                    ((skipped_count++))
                    continue
                fi

                mkdir -p "$output_dir"

                "$PYTHON_BIN" ./3-Cost/threat_budget_coverage.py \
                    --scenario-tasks "$scenario_tasks" \
                    --task-role "$task_role" \
                    --role-costs "$ROLE_COSTS_FILE" \
                    --scenario "$SCENARIO" \
                    --budget 5000000 \
                    --algorithm "$algorithm" \
                    --cost-scenario "$COST_SCENARIO" \
                    --coverage-mode "$COVERAGE_MODE" \
                    --task-alpha "$TASK_ALPHA" \
                    --current-roles "$CURRENT_ROLES" \
                    --target-coverages 50,75,80,90,95,100 \
                    --curve-budgets "$BUDGETS" \
                    --output-dir "$output_dir"

                status=$?

                if [[ $status -eq 0 ]]; then
                    ((success_count++))
                else
                    ((error_count++))
                fi

            done

            if [[ "$found_files" == false ]]; then
                echo "No task files found for year=$year method=$method"
            fi

        done
    done

    echo
    echo "============================================================"
    echo "Execution summary"
    echo "============================================================"
    echo "Successful: $success_count"
    echo "Failed:     $error_count"
    echo "Skipped:    $skipped_count"

    [[ $error_count -eq 0 ]]
}

run_plots() {

    local algorithm="$1"
    local csv_file="$2"
    local output_dir="$3"

    echo
    echo "============================================================"
    echo "Generating plots"
    echo "Algorithm : $algorithm"
    echo "CSV       : $csv_file"
    echo "Output    : $output_dir"
    echo "============================================================"

    if [[ ! -f "$csv_file" ]]; then
        echo "Error: CSV file not found:"
        echo "  $csv_file"
        return 1
    fi

    mkdir -p "$output_dir"

    "$PYTHON_BIN" ./3-Cost/plot_models_three_coverages.py \
        --algorithm "$algorithm" \
        --csv "$csv_file" \
        --output-dir "$output_dir"

    local status=$?

    if [[ $status -eq 0 ]]; then
        echo
        echo "Plots generated successfully."
    else
        echo
        echo "Plot generation failed. Exit code: $status"
    fi

    return $status
}

run_plots_greedy() {
    run_plots \
        "greedy" \
        "./output/batch_results_greedy/batch_experiments_greedy.csv" \
        "./output/plot_greedy"
}

run_plots_milp() {
    run_plots \
        "milp" \
        "./output/batch_results_milp/batch_experiments_milp.csv" \
        "./output/plot_milp"
}

run_plots_all() {

    run_plots_greedy
    local greedy_status=$?

    echo

    run_plots_milp
    local milp_status=$?

    echo
    echo "============================================================"
    echo "Plot generation summary"
    echo "============================================================"
    echo "Greedy : $greedy_status"
    echo "MILP   : $milp_status"

    [[ $greedy_status -eq 0 && $milp_status -eq 0 ]]
}


run_all_greedy_detailed() {
    run_detailed "greedy" "./output/results_greedy"
}

run_all_milp_detailed() {
    run_detailed "milp" "./output/results_milp"
}

run_all_detailed() {
    echo
    echo "Executing detailed Greedy optimization..."
    run_all_greedy_detailed
    local greedy_status=$?

    echo
    echo "Executing detailed MILP optimization..."
    run_all_milp_detailed
    local milp_status=$?

    echo
    echo "============================================================"
    echo "Detailed execution summary"
    echo "============================================================"
    echo "Greedy exit code: $greedy_status"
    echo "MILP exit code:   $milp_status"

    [[ $greedy_status -eq 0 && $milp_status -eq 0 ]]
}


run_milp() {
    run_batch "milp" "$MILP_OUTPUT_DIR"
}

run_both() {
    echo
    echo "Executing Greedy batch..."
    run_greedy
    local greedy_status=$?

    echo
    echo "Executing MILP batch..."
    run_milp
    local milp_status=$?

    echo
    echo "============================================================"
    echo "Execution summary"
    echo "============================================================"
    echo "Greedy exit code: $greedy_status"
    echo "MILP exit code:   $milp_status"

    if [[ $greedy_status -eq 0 && $milp_status -eq 0 ]]; then
        echo "Both algorithms completed successfully."
        return 0
    fi

    echo "At least one algorithm finished with errors."
    return 1
}

run_work_role_breadth_analysis() {
    local analysis_script="./4-Analysis/work_role_breadth_analysis.py"

    echo
    echo "============================================================"
    echo "Running Work Role breadth-effect analysis"
    echo "Ransomware 2024-2025 | Variants A-C | ATTACK-BERT"
    echo "============================================================"
    echo

    if [[ ! -f "$analysis_script" ]]; then
        echo "Error: analysis script not found:"
        echo "  $analysis_script"
        return 1
    fi

    "$PYTHON_BIN" "$analysis_script"
    local status=$?

    if [[ $status -eq 0 ]]; then
        echo
        echo "Work Role breadth-effect analysis completed successfully."
        echo "Output: ./output/work_role_breadth"
    else
        echo
        echo "Work Role breadth-effect analysis failed. Exit code: $status"
    fi

    return $status
}

run_sensitivity_tau_k_analysis() {
    local analysis_script="./5- analysis_results/run_sensitivity_tau_k.py"

    echo
    echo "============================================================"
    echo "Running tau/k sensitivity analysis"
    echo "ENISA 2024-2025 | Variants A-C | ATTACK-BERT"
    echo "============================================================"
    echo

    if [[ ! -f "$analysis_script" ]]; then
        echo "Error: analysis script not found:"
        echo "  $analysis_script"
        return 1
    fi

    "$PYTHON_BIN" "$analysis_script"
    local status=$?

    if [[ $status -eq 0 ]]; then
        echo
        echo "Tau/k sensitivity analysis completed successfully."
    else
        echo
        echo "Tau/k sensitivity analysis failed. Exit code: $status"
    fi

    return $status
}

run_parameter_sensitivity_analysis() {
    local analysis_script="./5- analysis_results/run_parameter_sensitivity.py"

    echo
    echo "============================================================"
    echo "Running alpha/lambda parameter sensitivity analysis"
    echo "Ransomware 2024-2025 | Variants A-C | ATTACK-BERT"
    echo "============================================================"
    echo

    if [[ ! -f "$analysis_script" ]]; then
        echo "Error: analysis script not found:"
        echo "  $analysis_script"
        return 1
    fi

    "$PYTHON_BIN" "$analysis_script"
    local status=$?

    if [[ $status -eq 0 ]]; then
        echo
        echo "Alpha/lambda parameter sensitivity analysis completed successfully."
        echo "Output: ./output/analysis_results/parameter_sensitivity"
    else
        echo
        echo "Alpha/lambda parameter sensitivity analysis failed. Exit code: $status"
    fi

    return $status
}

copy_all_models_to_website() {

    local source_dir="./output/all_models"
    local target_dir="../data/all_models"

    echo
    echo "============================================================"
    echo "Copying all_models to website data"
    echo "Source:      $source_dir"
    echo "Destination: $target_dir"
    echo "============================================================"
    echo

    if [[ ! -d "$source_dir" ]]; then
        echo "Error: source directory not found:"
        echo "  $source_dir"
        return 1
    fi

    # Remove previous version
    rm -rf "$target_dir"

    # Ensure parent directory exists
    mkdir -p "$(dirname "$target_dir")"

    # Copy complete directory
    cp -R "$source_dir" "$target_dir"

    local status=$?

    if [[ $status -eq 0 ]]; then
        echo
        echo "all_models copied successfully."
    else
        echo
        echo "Error copying all_models. Exit code: $status"
    fi

    return $status
}

pause_menu() {
    echo
    read -r -p "Press Enter to return to the menu..."
}

# ----------------------------
# Main menu
# ----------------------------

while true; do
    print_header

    echo "1) Generate ENISA ATT&CK mappings"
    echo "2) Generate task and role mappings"
    echo "3) Copy scenario data to website"
    echo "4) Run Greedy optimization (batch)"
    echo "5) Run MILP optimization (batch)"
    echo "6) Run Greedy and MILP (batch)"
    echo "7) Run detailed Greedy"
    echo "8) Run detailed MILP"
    echo "9) Run detailed all"
    echo "10) Generate Greedy plots"
    echo "11) Generate MILP plots"
    echo "12) Generate all plots"
    echo "13) Run Work Role breadth-effect analysis"
    echo "14) Run tau/k sensitivity analysis"
    echo "15) Run alpha/lambda parameter sensitivity analysis"
    echo "16) Exit"

    read -r -p "Select an option [1-16]: " option

    case "$option" in
        1)
            run_enisa_mapping
            pause_menu
            ;;
        2)
            run_mapping
            pause_menu
            ;;
        3)
            copy_all_models_to_website
            pause_menu
            ;;
        4)
            run_greedy
            pause_menu
            ;;
        5)
            run_milp
            pause_menu
            ;;
        6)
            run_both
            pause_menu
            ;;
        7)
            run_all_greedy_detailed
            pause_menu
            ;;
        8)
            run_all_milp_detailed
            pause_menu
            ;;
        9)
            run_all_detailed
            pause_menu
            ;;
        10)
            run_plots_greedy
            pause_menu
            ;;
        11)
            run_plots_milp
            pause_menu
            ;;
        12)
            run_plots_all
            pause_menu
            ;;
        13)
            run_work_role_breadth_analysis
            pause_menu
            ;;
        14)
            run_sensitivity_tau_k_analysis
            pause_menu
            ;;
        15)
            run_parameter_sensitivity_analysis
            pause_menu
            ;;
        16)
            exit 0
            ;;        
        *)
            echo
            echo "Invalid option: $option"
            pause_menu
            ;;
    esac
done
