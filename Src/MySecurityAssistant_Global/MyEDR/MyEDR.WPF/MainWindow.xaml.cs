using System.Windows;
using System.Windows.Input;
using MyEDR.WPF.ViewModels;
using MyEDR.Core.Interfaces;
namespace MyEDR.WPF;


public partial class MainWindow : Window
{
    private readonly IBackendBridge _backendBridge;
    public MainWindow(MainViewModel viewModel, IBackendBridge backendBridge)
    {
        InitializeComponent();

        DataContext = viewModel;
        _backendBridge = backendBridge;

        this.Closing += MainWindow_Closing;
    }

    private bool _isClosing = false;

    private async void MainWindow_Closing(
        object? sender,
        System.ComponentModel.CancelEventArgs e)
    {
        if (_isClosing)
            return;

        e.Cancel = true;
        _isClosing = true;

        try
        {
            await _backendBridge.StopBackendAsync();
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message);
        }

        Application.Current.Shutdown();
    }

    private void MinimizeButton_Click(object sender, RoutedEventArgs e)
    {
        this.WindowState = WindowState.Minimized;
    }
    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2)
        {
            this.WindowState = this.WindowState == WindowState.Maximized
                ? WindowState.Normal
                : WindowState.Maximized;

            return;
        }

        DragMove();
    }
    private void MaximizeButton_Click(object sender, RoutedEventArgs e)
    {
        this.WindowState = this.WindowState == WindowState.Maximized
            ? WindowState.Normal
            : WindowState.Maximized;
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        this.Close();
    }
}