import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import os
from matplotlib.ticker import MaxNLocator, AutoMinorLocator


plt.rcParams['font.family'] = 'serif'
plt.rcParams['font.serif'] = ['Times New Roman']
plt.rcParams['mathtext.fontset'] = 'stix'

plt.rcParams['font.size'] = 18          
plt.rcParams['axes.labelsize'] = 22     
plt.rcParams['xtick.labelsize'] = 18    
plt.rcParams['ytick.labelsize'] = 18    
plt.rcParams['legend.fontsize'] = 16

plt.rcParams['axes.linewidth'] = 1.0        
plt.rcParams['xtick.direction'] = 'in'
plt.rcParams['ytick.direction'] = 'in'
plt.rcParams['xtick.top'] = True
plt.rcParams['ytick.right'] = True
plt.rcParams['xtick.major.size'] = 6
plt.rcParams['xtick.major.width'] = 0.8     
plt.rcParams['ytick.major.size'] = 6
plt.rcParams['ytick.major.width'] = 0.8

plt.rcParams['figure.autolayout'] = True

OUTPUT_DIR = "figures_box"
if not os.path.exists(OUTPUT_DIR):
    os.makedirs(OUTPUT_DIR)

def load_data(filename):
    return pd.read_csv(os.path.join("data_raw", filename))

def plot_paper_boxplot(csv_file, x_label, output_file):
    df = load_data(csv_file)

    fig, ax = plt.subplots(figsize=(6.5, 5))

    box_fill_color = '#004a99'
    line_color = 'black'
    main_linewidth = 1.0  
    median_color = '#d62728'

    flier_props = dict(
        marker='o', 
        markerfacecolor='none', 
        markeredgecolor='#404040', 
        markersize=3.5,            
        markeredgewidth=0.6,       
        alpha=0.8
    )

    box_props = dict(facecolor=box_fill_color, alpha=0.9, edgecolor=line_color, linewidth=main_linewidth)
    median_props = dict(color=median_color, linewidth=1.5, solid_capstyle='butt')
    whisker_props = dict(color=line_color, linewidth=main_linewidth, linestyle='-')
    cap_props = dict(color=line_color, linewidth=main_linewidth)

    sns.boxplot(
        x='x_metric',
        y='time_ms',
        data=df,
        ax=ax,
        width=0.6,
        linewidth=main_linewidth,
        boxprops=box_props,
        medianprops=median_props,
        whiskerprops=whisker_props,
        capprops=cap_props,
        flierprops=flier_props,
        patch_artist=True
    )

    ax.yaxis.set_major_locator(MaxNLocator(nbins=5, integer=True))
    ax.yaxis.set_minor_locator(AutoMinorLocator(2))

    ax.set_xlabel(x_label, labelpad=10)
    ax.set_ylabel("Runtime (ms)", labelpad=10)

    ax.grid(True, which='major', axis='y', linestyle='--', linewidth=0.6, alpha=0.5, color='gray')
    ax.set_axisbelow(True)

    plt.savefig(f"{OUTPUT_DIR}/{output_file}", format='pdf', dpi=600)
    print(f"Generated [PDF]: {output_file}")
    plt.close()


print(">>> Generating Clean & Sharp Boxplots...")

# 1. Attributes vs Issuance
plot_paper_boxplot(
    "exp_issuance.csv",
    x_label="Number of Attributes",
    output_file="fig_issuance.pdf"
)

# 2. Attributes vs Proof Gen
plot_paper_boxplot(
    "exp_proof.csv",
    x_label="Number of Attributes",
    output_file="fig_proof_gen.pdf"
)

# 3. Attributes vs Verification
plot_paper_boxplot(
    "exp_verify.csv",
    x_label="Number of Attributes",
    output_file="fig_verification.pdf"
)

# 4. Revocation Size vs Proof Gen
plot_paper_boxplot(
    "exp_revocation.csv",
    x_label="Revocation List Size",
    output_file="fig_revocation.pdf"
)

print(f"\n✅ All figures saved to '{OUTPUT_DIR}/'.")